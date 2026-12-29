// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::retry::RetryTokens;
use crate::support::{providers, providers_for};
use crate::tls::QuicConnection;
use crate::wire::SystemRandom;
use base_endpoint::tls::{Acceptor, Connector};
use std::net::{Ipv4Addr, SocketAddr};

const TIME: Duration = Duration::from_secs(10);

type Peer = Connection<QuicConnection>;

fn id(byte: u8) -> ConnectionId {
    ConnectionId::new(&[byte; 8]).unwrap()
}

const CLIENT_ID: u8 = 1;
const ORIGINAL_DESTINATION: u8 = 2;
const SERVER_ID: u8 = 3;

fn connect(connector: &Connector, parameters: &TransportParameters) -> Peer {
    Connection::connect(
        connector,
        "localhost",
        Version::V1,
        parameters,
        id(CLIENT_ID),
        id(ORIGINAL_DESTINATION),
        TIME,
    )
    .unwrap()
}

/// The datagrams `peer` has to send now.
fn flush(peer: &mut Peer, time: Duration) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut output = [0; DATAGRAM_SIZE];
    while let Some(size) = peer.send(&mut output, time) {
        datagrams.push(output[..size].to_vec());
        assert!(
            datagrams.len() < 100,
            "a connection that never stops sending"
        );
    }
    datagrams
}

/// The long header of a datagram's first packet.
fn long_header(datagram: &[u8]) -> LongHeader<'_> {
    match Header::parse(datagram, |_| None).unwrap() {
        Header::Long(header) => header,
        Header::Short(_) => panic!("a long header"),
    }
}

/// A server accepting the client's first datagrams, its ClientHello, with `parameters`, and receiving them.
fn accept_with(
    acceptor: &Acceptor,
    datagrams: &mut [Vec<u8>],
    parameters: &TransportParameters,
    retry: Option<ConnectionId>,
) -> Peer {
    let mut server = Connection::accept(
        acceptor,
        &long_header(&datagrams[0]),
        parameters,
        id(SERVER_ID),
        retry,
        TIME,
    )
    .unwrap();
    for datagram in datagrams {
        server.receive(datagram, TIME);
    }
    server
}

fn accept(acceptor: &Acceptor, datagrams: &mut [Vec<u8>], retry: Option<ConnectionId>) -> Peer {
    accept_with(acceptor, datagrams, &TransportParameters::default(), retry)
}

/// A client with `client` parameters and a server with `server` parameters that has received its first datagrams.
fn start(
    connector: &Connector,
    acceptor: &Acceptor,
    client: &TransportParameters,
    server: &TransportParameters,
) -> (Peer, Peer) {
    let mut client = connect(connector, client);
    let mut first = flush(&mut client, TIME);
    let server = accept_with(acceptor, &mut first, server, None);
    (client, server)
}

/// What a test saw pass between a client and a server.
#[derive(Default)]
struct Log {
    /// The size of each datagram sent, the client's and the server's, with whether its first packet was Initial.
    client: Vec<(usize, bool)>,
    server: Vec<(usize, bool)>,
    /// The bytes the server sent and received until it validated the client's address.
    unvalidated: (u64, u64),
}

/// Lets `client` and `server` exchange datagrams from `time` until neither has more to send, taking deadlines due within a second, such as delayed acknowledgments; returns what passed and the time it ended.
fn exchange(client: &mut Peer, server: &mut Peer, mut time: Duration) -> (Log, Duration) {
    let mut log = Log::default();
    for _ in 0..40 {
        let from_client = flush(client, time);
        for mut datagram in from_client.iter().cloned() {
            log.client
                .push((datagram.len(), datagram[0] & 0xb0 == 0x80));
            server.receive(&mut datagram, time);
        }
        let from_server = flush(server, time);
        if !server.address_validated {
            log.unvalidated = (server.sent_size, server.received_size);
            assert!(server.sent_size <= 3 * server.received_size);
        }
        for mut datagram in from_server.iter().cloned() {
            log.server
                .push((datagram.len(), datagram[0] & 0xb0 == 0x80));
            client.receive(&mut datagram, time);
        }
        if from_client.is_empty() && from_server.is_empty() {
            let next = [client.deadline(), server.deadline()]
                .into_iter()
                .flatten()
                .min()
                .filter(|&next| next < time + Duration::from_secs(1));
            let Some(next) = next else {
                return (log, time);
            };
            time = time.max(next);
            client.on_deadline(time);
            server.on_deadline(time);
        }
    }
    panic!("an exchange that never ends");
}

/// A client and a server that completed their handshake, and the time it ended.
fn established() -> (Peer, Peer, Duration) {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    let (_, time) = exchange(&mut client, &mut server, TIME);
    (client, server, time)
}

/// The probe timeout once the handshake is confirmed, with the default `max_ack_delay`.
const CONFIRMED_PROBE_TIMEOUT: Duration = PROBE_TIMEOUT
    .checked_add(Duration::from_millis(25))
    .unwrap();

#[test]
fn a_client_and_a_server_complete_and_confirm_the_handshake() {
    let (connector, acceptor) = providers();
    let mut client = connect(&connector, &TransportParameters::default());
    assert_eq!(client.state(), State::Handshaking);
    assert_eq!(client.local_id(), &id(CLIENT_ID));
    // The ClientHello, with a post-quantum key share, takes two datagrams.
    let mut datagrams = flush(&mut client, TIME);
    assert_eq!(datagrams.len(), 2);
    assert!(
        datagrams
            .iter()
            .all(|datagram| datagram.len() == DATAGRAM_SIZE)
    );
    let mut server = accept(&acceptor, &mut datagrams, None);
    let (log, _) = exchange(&mut client, &mut server, TIME);
    for peer in [&client, &server] {
        assert_eq!(peer.state(), State::Established);
        assert!(peer.is_handshake_confirmed());
        assert_eq!(peer.error(), None);
    }
    // Each side checked the other's identifiers.
    let server_parameters = client.peer_parameters().unwrap();
    assert_eq!(
        server_parameters.original_destination_connection_id,
        Some(id(ORIGINAL_DESTINATION))
    );
    assert_eq!(
        server_parameters.initial_source_connection_id,
        Some(id(SERVER_ID))
    );
    assert_eq!(server_parameters.retry_source_connection_id, None);
    assert_eq!(
        server
            .peer_parameters()
            .unwrap()
            .initial_source_connection_id,
        Some(id(CLIENT_ID))
    );
    assert_eq!(client.remote_id, id(SERVER_ID));
    // Every datagram with an Initial packet from the client is padded, and from the server when it is ack-eliciting.
    for &(size, initial) in &log.client {
        assert!(!initial || size == DATAGRAM_SIZE, "{size}");
    }
    assert_eq!(log.server[0], (DATAGRAM_SIZE, true));
    // Both discarded their Initial and Handshake keys, and their handshake data with them.
    for peer in [&client, &server] {
        assert!(!peer.crypto.has_keys(Level::Initial));
        assert!(!peer.crypto.has_keys(Level::Handshake));
        assert!(peer.spaces[0].crypto.is_empty() && peer.spaces[1].crypto.is_empty());
    }
    // Nothing more to send, and no deadline but the absent idle timeout.
    assert_eq!(client.deadline(), None);
    assert_eq!(server.deadline(), None);
}

#[test]
fn a_server_sends_at_most_three_times_what_it_received_until_the_address_is_validated() {
    // A certificate too large for the server's first flight.
    let names = (0..200)
        .map(|index| format!("a-long-name-for-a-large-certificate-{index}.localhost"))
        .chain(["localhost".to_owned()])
        .collect();
    let (connector, acceptor) = providers_for(names);
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    // Before anything else arrives, the server sends exactly up to its limit, and then waits, setting no deadline.
    let flight = flush(&mut server, TIME);
    let sent: usize = flight.iter().map(Vec::len).sum();
    assert_eq!(sent as u64, 3 * server.received_size);
    assert!(server.is_amplification_limited());
    assert_eq!(server.deadline(), None);
    for mut datagram in flight {
        client.receive(&mut datagram, TIME);
    }
    // The client's acknowledgments lift the limit, and the handshake completes.
    exchange(&mut client, &mut server, TIME);
    assert!(server.is_handshake_confirmed() && client.is_handshake_confirmed());
}

#[test]
fn a_client_follows_one_retry() {
    let (connector, acceptor) = providers();
    let mut tokens =
        RetryTokens::new(acceptor.clone(), &mut SystemRandom, Duration::from_secs(10)).unwrap();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
    let mut client = connect(&connector, &TransportParameters::default());
    let first = flush(&mut client, TIME);
    let mut output = [0; DATAGRAM_SIZE];
    let retry_source = id(4);
    let retry = tokens
        .retry(
            &mut SystemRandom,
            &long_header(&first[0]),
            &retry_source,
            address,
            TIME,
            &mut output,
        )
        .unwrap()
        .to_vec();
    // A Retry with its tag changed, and one for another identifier, are refused.
    let mut forged = retry.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(!client.receive_retry(&connector, &forged).unwrap());
    let mut misdirected = retry.clone();
    misdirected[6] ^= 1;
    assert!(!client.receive_retry(&connector, &misdirected).unwrap());
    assert!(!client.receive_retry(&connector, &[0x40]).unwrap());
    // `receive` drops a Retry, which `receive_retry` takes.
    client.receive(&mut retry.clone(), TIME);
    assert_eq!(client.retry_source, None);
    assert!(client.receive_retry(&connector, &retry).unwrap());
    // At most one.
    assert!(!client.receive_retry(&connector, &retry).unwrap());
    // The client sends its ClientHello again, with the token, to the Retry's source identifier.
    let mut second = flush(&mut client, TIME);
    assert_eq!(second.len(), 2);
    let header = long_header(&second[0]);
    assert_eq!(header.destination(), &*retry_source);
    let packet = LongPacket::parse(header).unwrap();
    let original = tokens
        .validate(packet.token(), &header, address, TIME)
        .unwrap();
    assert_eq!(original, id(ORIGINAL_DESTINATION));
    let mut server = accept(&acceptor, &mut second, Some(original));
    assert!(server.address_validated);
    exchange(&mut client, &mut server, TIME);
    assert!(client.is_handshake_confirmed() && server.is_handshake_confirmed());
    assert_eq!(
        client.peer_parameters().unwrap().retry_source_connection_id,
        Some(retry_source)
    );
    // A Retry after the server's Initial is refused, as one to a server is.
    assert!(!client.receive_retry(&connector, &retry).unwrap());
    assert!(!server.receive_retry(&connector, &retry).unwrap());
}

#[test]
fn a_client_refuses_a_server_whose_identifiers_do_not_match() {
    let (connector, acceptor) = providers();
    let mut client = connect(&connector, &TransportParameters::default());
    let mut first = flush(&mut client, TIME);
    // The server claims a Retry that the client never received.
    let mut server = accept(&acceptor, &mut first, Some(id(9)));
    exchange(&mut client, &mut server, TIME);
    let Some(ConnectionError::Local(close)) = client.error() else {
        panic!("{:?}", client.error());
    };
    assert_eq!(
        close.error_code,
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR.0
    );
    assert_eq!(client.state(), State::Closing);
    // The server took the CONNECTION_CLOSE, in an Initial packet.
    assert_eq!(server.state(), State::Draining);
    let Some(ConnectionError::Remote(close)) = server.error() else {
        panic!("{:?}", server.error());
    };
    assert_eq!(
        close.error_code,
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR.0
    );
}

#[test]
fn closing_sends_connection_close_and_ends_after_three_probe_timeouts() {
    let (mut client, mut server, time) = established();
    client.close(VarInt::from_u32(7), b"done", time);
    assert_eq!(client.state(), State::Closing);
    // Closing again changes nothing.
    client.close(VarInt::from_u32(8), b"", time);
    exchange(&mut client, &mut server, time);
    let close = Close {
        error_code: 7,
        frame_type: None,
        reason: b"done".to_vec(),
    };
    assert_eq!(client.error(), Some(&ConnectionError::Local(close.clone())));
    assert_eq!(server.error(), Some(&ConnectionError::Remote(close)));
    assert_eq!(server.state(), State::Draining);
    // A draining connection sends nothing; a closing one answers the first, second, fourth… datagram it receives.
    assert!(flush(&mut server, time).is_empty());
    let mut answers = Vec::new();
    for _ in 0..4 {
        client.receive(&mut [0x40; 30], time);
        answers.push(flush(&mut client, time).len());
    }
    assert_eq!(answers, [1, 1, 0, 1]);
    let end = time + 3 * CONFIRMED_PROBE_TIMEOUT;
    for peer in [&mut client, &mut server] {
        assert_eq!(peer.deadline(), Some(end));
        peer.on_deadline(end - Duration::from_millis(1));
        assert_ne!(peer.state(), State::Closed);
        peer.on_deadline(end);
        assert_eq!(peer.state(), State::Closed);
        assert_eq!(peer.deadline(), None);
        assert!(flush(peer, end).is_empty());
        peer.receive(&mut [0x40; 30], end);
    }
}

#[test]
fn an_application_close_during_the_handshake_is_an_application_error() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    server.close(VarInt::from_u32(7), b"not now", TIME);
    let mut datagrams = flush(&mut server, TIME);
    assert_eq!(datagrams.len(), 1);
    for datagram in &mut datagrams {
        client.receive(datagram, TIME);
    }
    let Some(ConnectionError::Remote(close)) = client.error() else {
        panic!("{:?}", client.error());
    };
    assert_eq!(
        close,
        &Close {
            error_code: TransportErrorCode::APPLICATION_ERROR.0,
            frame_type: Some(0),
            reason: Vec::new(),
        }
    );
}

#[test]
fn a_connection_closes_silently_after_its_idle_timeout() {
    let (connector, acceptor) = providers();
    let parameters = TransportParameters {
        max_idle_timeout: 5_000,
        ..TransportParameters::default()
    };
    let (mut client, mut server) = start(
        &connector,
        &acceptor,
        &parameters,
        &TransportParameters::default(),
    );
    let (_, time) = exchange(&mut client, &mut server, TIME);
    // The server's own is none, so the client's applies to both, from the last packet each processed.
    // The client's last was the server's HANDSHAKE_DONE; the server's, the client's delayed acknowledgment.
    let end = TIME + Duration::from_secs(5);
    assert_eq!(client.deadline(), Some(end));
    assert_eq!(server.deadline(), Some(time + Duration::from_secs(5)));
    client.on_deadline(end);
    assert_eq!(client.error(), Some(&ConnectionError::IdleTimeout));
    assert_eq!(client.state(), State::Closed);
    // The server notices when it next sends.
    let end = time + Duration::from_secs(5);
    assert!(flush(&mut server, end).is_empty());
    assert_eq!(server.error(), Some(&ConnectionError::IdleTimeout));
}

#[test]
fn an_idle_timeout_is_at_least_three_probe_timeouts() {
    let (connector, acceptor) = providers();
    let parameters = TransportParameters {
        max_idle_timeout: 1,
        ..TransportParameters::default()
    };
    let server_parameters = TransportParameters {
        max_idle_timeout: 2,
        ..TransportParameters::default()
    };
    let (mut client, mut server) = start(&connector, &acceptor, &parameters, &server_parameters);
    let (_, time) = exchange(&mut client, &mut server, TIME);
    // From the last packet the client processed: the server's HANDSHAKE_DONE, before the delayed acknowledgment it sent.
    assert!(time > TIME);
    assert_eq!(client.deadline(), Some(TIME + 3 * CONFIRMED_PROBE_TIMEOUT));
}

/// Sends `frames` from `from` in a packet at `level`, which `to` receives.
fn inject(from: &mut Peer, to: &mut Peer, level: Level, frames: &[u8], time: Duration) {
    from.injected = Some((level, frames.to_vec()));
    for mut datagram in flush(from, time) {
        to.receive(&mut datagram, time);
    }
    assert_eq!(from.injected, None);
}

/// The transport error that closed `peer`.
fn local_error(peer: &Peer) -> Option<(TransportErrorCode, Option<u64>)> {
    match peer.error()? {
        ConnectionError::Local(close) => {
            Some((TransportErrorCode(close.error_code), close.frame_type))
        }
        _ => None,
    }
}

#[test]
fn frames_a_peer_may_not_send_close_the_connection() {
    let violation = TransportErrorCode::PROTOCOL_VIOLATION;
    for (frames, error, frame_type) in [
        // HANDSHAKE_DONE and NEW_TOKEN from a client.
        (&[0x1e][..], violation, 0x1e),
        (&[0x07, 0x01, 0xaa], violation, 0x07),
        // An ACK of a packet never sent.
        (&[0x02, 0x40, 0xff, 0x00, 0x00, 0x00], violation, 0x02),
        // A stream the client opens, beyond the limit of zero, and one the server would open.
        (
            &[0x08, 0x00, 0x00],
            TransportErrorCode::STREAM_LIMIT_ERROR,
            0x08,
        ),
        (
            &[0x08, 0x01, 0x00],
            TransportErrorCode::STREAM_STATE_ERROR,
            0x08,
        ),
        (
            &[0x04, 0x00, 0x00, 0x00],
            TransportErrorCode::STREAM_LIMIT_ERROR,
            0x04,
        ),
        // RETIRE_CONNECTION_ID, DATAGRAM.
        (&[0x19, 0x00], violation, 0x19),
        (&[0x30, 0xaa], violation, 0x30),
        // A frame that does not parse.
        (&[0x1f], TransportErrorCode::FRAME_ENCODING_ERROR, 0x1f),
    ] {
        let (mut client, mut server, time) = established();
        inject(&mut client, &mut server, Level::OneRtt, frames, time);
        assert_eq!(
            local_error(&server),
            Some((error, Some(frame_type))),
            "{frames:02x?}"
        );
    }
}

#[test]
fn frames_without_streams_or_identifiers_are_taken_in_stride() {
    let (mut client, mut server, time) = established();
    // PING, MAX_DATA, DATA_BLOCKED, MAX_STREAMS, STREAMS_BLOCKED, PATH_RESPONSE, NEW_CONNECTION_ID.
    let mut frames = vec![0x01, 0x10, 0x01, 0x14, 0x01, 0x12, 0x01, 0x16, 0x01, 0x1b];
    frames.extend([0; PATH_DATA_SIZE]);
    frames.extend([0x18, 0x01, 0x00, 0x08]);
    frames.extend([5; 8]);
    frames.extend([0; 16]);
    inject(&mut client, &mut server, Level::OneRtt, &frames, time);
    assert_eq!(server.error(), None);
    // A PATH_CHALLENGE is answered at once.
    let mut challenge = vec![0x1a];
    challenge.extend([7; PATH_DATA_SIZE]);
    inject(&mut client, &mut server, Level::OneRtt, &challenge, time);
    assert_eq!(server.path_response, Some([7; PATH_DATA_SIZE]));
    let mut datagrams = flush(&mut server, time);
    assert_eq!(datagrams.len(), 1);
    assert_eq!(server.path_response, None);
    client.receive(&mut datagrams[0], time);
    assert_eq!(client.error(), None);
}

#[test]
fn a_client_takes_new_token_and_refuses_retiring_its_only_identifier() {
    let (mut client, mut server, time) = established();
    inject(
        &mut server,
        &mut client,
        Level::OneRtt,
        &[0x07, 0x01, 0xaa],
        time,
    );
    assert_eq!(client.error(), None);
    inject(&mut server, &mut client, Level::OneRtt, &[0x19, 0x00], time);
    assert_eq!(
        local_error(&client),
        Some((TransportErrorCode::PROTOCOL_VIOLATION, Some(0x19)))
    );
}

#[test]
fn a_frame_not_allowed_at_its_level_closes_the_connection() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    // The server's first flight gives the client Handshake keys; its Handshake packet then carries PATH_CHALLENGE.
    for mut datagram in flush(&mut server, TIME) {
        client.receive(&mut datagram, TIME);
    }
    let mut challenge = vec![0x1a];
    challenge.extend([7; PATH_DATA_SIZE]);
    inject(&mut client, &mut server, Level::Handshake, &challenge, TIME);
    assert_eq!(
        local_error(&server),
        Some((TransportErrorCode::PROTOCOL_VIOLATION, Some(0x1a)))
    );
}

#[test]
fn constructors_refuse_what_the_connection_cannot_carry() {
    let (connector, acceptor) = providers();
    let parameters = TransportParameters::default();
    let refused = |result: io::Result<Peer>| result.err().unwrap().kind();
    let connect = |version, parameters: &TransportParameters, original: &[u8]| {
        Connection::connect(
            &connector,
            "localhost",
            version,
            parameters,
            id(CLIENT_ID),
            ConnectionId::new(original).unwrap(),
            TIME,
        )
    };
    let original = [ORIGINAL_DESTINATION; 8];
    assert_eq!(
        refused(connect(Version(5), &parameters, &original)),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        refused(connect(Version::V1, &parameters, &original[..7])),
        io::ErrorKind::InvalidInput
    );
    for parameters in [
        TransportParameters {
            retry_source_connection_id: Some(id(4)),
            ..parameters
        },
        TransportParameters {
            initial_max_streams_bidi: 1,
            ..parameters
        },
        TransportParameters {
            initial_max_streams_uni: 1,
            ..parameters
        },
        TransportParameters {
            max_datagram_frame_size: Some(1200),
            ..parameters
        },
        TransportParameters {
            max_udp_payload_size: 1,
            ..parameters
        },
    ] {
        assert_eq!(
            refused(connect(Version::V1, &parameters, &original)),
            io::ErrorKind::InvalidInput
        );
    }
    let mut client = Connection::connect(
        &connector,
        "localhost",
        Version::V1,
        &parameters,
        id(CLIENT_ID),
        id(ORIGINAL_DESTINATION),
        TIME,
    )
    .unwrap();
    let first = flush(&mut client, TIME).remove(0);
    let accept = |header: &LongHeader<'_>, retry| {
        Connection::accept(&acceptor, header, &parameters, id(SERVER_ID), retry, TIME)
    };
    assert!(accept(&long_header(&first), None).is_ok());
    assert_eq!(
        refused(accept(
            &long_header(&first),
            Some(ConnectionId::new(&[1; 7]).unwrap())
        )),
        io::ErrorKind::InvalidInput
    );
    // Another version, and an identifier too long for these versions.
    let mut other = first.clone();
    other[1..5].copy_from_slice(&[0, 0, 0, 5]);
    assert_eq!(
        refused(accept(&long_header(&other), None)),
        io::ErrorKind::InvalidInput
    );
    let mut long = vec![0xc0, 0, 0, 0, 1, 21];
    long.extend([0; 21]);
    long.push(0);
    assert_eq!(
        refused(accept(&long_header(&long), None)),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn send_needs_room_for_a_full_datagram() {
    let (connector, _) = providers();
    let mut client = connect(&connector, &TransportParameters::default());
    assert_eq!(client.send(&mut [0; DATAGRAM_SIZE - 1], TIME), None);
    assert_eq!(flush(&mut client, TIME).len(), 2);
}
