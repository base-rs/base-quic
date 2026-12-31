// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::retry::RetryTokens;
use crate::support::faulty::Faulty;
use crate::support::{self, owned};
use crate::tls::QuicConnection;
use crate::transport_parameters::PreferredAddress;
use crate::wire::SystemRandom;
use base_endpoint::tls::{Acceptor, Connector, TlsSession};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

mod quinn;
mod streams;

const TIME: Duration = Duration::from_secs(10);

type Peer = Connection<Faulty<QuicConnection>>;

/// The default provider's client and server, which fail where a test says.
fn faulty((connector, acceptor): (Connector, Acceptor)) -> (Faulty<Connector>, Faulty<Acceptor>) {
    (Faulty::new(connector), Faulty::new(acceptor))
}

fn providers() -> (Faulty<Connector>, Faulty<Acceptor>) {
    faulty(support::providers())
}

fn providers_for(names: Vec<String>) -> (Faulty<Connector>, Faulty<Acceptor>) {
    faulty(support::providers_for(names))
}

fn id(byte: u8) -> ConnectionId {
    ConnectionId::new(&[byte; 8]).unwrap()
}

const CLIENT_ID: u8 = 1;
const ORIGINAL_DESTINATION: u8 = 2;
const SERVER_ID: u8 = 3;

fn connect(connector: &Faulty<Connector>, parameters: &TransportParameters) -> Peer {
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
    acceptor: &Faulty<Acceptor>,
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
        server.receive(owned(datagram), TIME);
    }
    server
}

fn accept(
    acceptor: &Faulty<Acceptor>,
    datagrams: &mut [Vec<u8>],
    retry: Option<ConnectionId>,
) -> Peer {
    accept_with(acceptor, datagrams, &TransportParameters::default(), retry)
}

/// A client with `client` parameters and a server with `server` parameters that has received its first datagrams.
fn start(
    connector: &Faulty<Connector>,
    acceptor: &Faulty<Acceptor>,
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
}

/// Lets `client` and `server` exchange datagrams from `time` until neither has more to send, taking deadlines due within a second, such as delayed acknowledgments; returns what passed and the time it ended.
fn exchange(client: &mut Peer, server: &mut Peer, mut time: Duration) -> (Log, Duration) {
    let mut log = Log::default();
    for _ in 0..40 {
        let from_client = flush(client, time);
        for datagram in from_client.iter().cloned() {
            log.client
                .push((datagram.len(), datagram[0] & 0xb0 == 0x80));
            server.receive(owned(&datagram), time);
        }
        let from_server = flush(server, time);
        assert!(server.address_validated || server.sent_size <= 3 * server.received_size);
        for datagram in from_server.iter().cloned() {
            log.server
                .push((datagram.len(), datagram[0] & 0xb0 == 0x80));
            client.receive(owned(&datagram), time);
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
        assert_eq!(peer.session().negotiated_protocol(), None);
    }
    assert_eq!(client.session().peer_certificates().len(), 1);
    assert_eq!(server.session().peer_certificates().len(), 0);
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
    for &(size, initial) in &log.server {
        assert!(!initial || size == DATAGRAM_SIZE, "{size}");
    }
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
    // Before anything else arrives, the server sends exactly up to its limit, and then waits, setting no deadline but the handshake's idle limit.
    let flight = flush(&mut server, TIME);
    let sent: usize = flight.iter().map(Vec::len).sum();
    assert_eq!(sent as u64, 3 * server.received_size);
    assert!(server.is_amplification_limited());
    assert_eq!(server.deadline(), Some(TIME + HANDSHAKE_IDLE_TIMEOUT_LIMIT));
    for datagram in flight {
        client.receive(owned(&datagram), TIME);
    }
    // The client's acknowledgments lift the limit, and its first Handshake packet validates its address; the handshake completes.
    assert!(!server.address_validated);
    exchange(&mut client, &mut server, TIME);
    assert!(server.address_validated);
    assert!(server.is_handshake_confirmed() && client.is_handshake_confirmed());
}

#[test]
fn a_client_follows_one_retry() {
    let (connector, acceptor) = providers();
    let mut tokens = RetryTokens::new(
        acceptor.inner.clone(),
        &mut SystemRandom,
        Duration::from_secs(10),
    )
    .unwrap();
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
    let mut other = Connection::connect(
        &connector,
        "localhost",
        Version::V1,
        &TransportParameters::default(),
        id(7),
        id(ORIGINAL_DESTINATION),
        TIME,
    )
    .unwrap();
    let other_first = flush(&mut other, TIME);
    let mut other_output = [0; DATAGRAM_SIZE];
    let misdirected = tokens
        .retry(
            &mut SystemRandom,
            &long_header(&other_first[0]),
            &retry_source,
            address,
            TIME,
            &mut other_output,
        )
        .unwrap();
    assert!(other.receive_retry(&connector, misdirected).unwrap());
    assert!(!client.receive_retry(&connector, misdirected).unwrap());
    assert!(!client.receive_retry(&connector, &[0x40]).unwrap());
    // One without a token, and one whose source identifier is too long for these versions.
    let header_size = 1 + 4 + 1 + 8 + 1 + 8;
    let tokenless = [&retry[..header_size], &retry[retry.len() - TAG_SIZE..]].concat();
    assert!(!client.receive_retry(&connector, &tokenless).unwrap());
    let mut long_source = retry[..1 + 4 + 1 + 8].to_vec();
    long_source.push(21);
    long_source.extend([4; 21]);
    long_source.extend(&retry[header_size..]);
    assert!(!client.receive_retry(&connector, &long_source).unwrap());
    // `receive` drops a Retry, which `receive_retry` takes.
    client.receive(owned(&retry.clone()), TIME);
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
        client.receive(owned(&[0x40; 30]), time);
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
        peer.receive(owned(&[0x40; 30]), end);
    }
}

#[test]
fn an_application_close_during_the_handshake_is_an_application_error() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    server.close(VarInt::from_u32(7), b"not now", TIME);
    // Before the handshake is confirmed, the probe timeout leaves out the peer's `max_ack_delay`.
    assert_eq!(server.deadline(), Some(TIME + 3 * PROBE_TIMEOUT));
    let mut datagrams = flush(&mut server, TIME);
    assert_eq!(datagrams.len(), 1);
    for datagram in &mut datagrams {
        client.receive(owned(datagram), TIME);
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

/// Until its handshake is confirmed, a connection waits at most ten seconds for a packet, with no idle timeout or a longer one, so that a server forgets a client that vanished, or that an attacker forged; once it is confirmed, the idle timeouts alone apply.
#[test]
fn a_handshake_waits_at_most_ten_seconds_for_a_packet() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let long = TransportParameters {
        max_idle_timeout: 60_000,
        ..defaults
    };
    for (client_parameters, server_parameters) in [(&defaults, &defaults), (&long, &long)] {
        let (client, mut server) =
            start(&connector, &acceptor, client_parameters, server_parameters);
        // The client's first flight reached the server, which answers, and hears nothing more.
        flush(&mut server, TIME);
        let deadline = TIME + Duration::from_secs(10);
        assert_eq!(server.deadline(), Some(deadline));
        server.on_deadline(deadline - Duration::from_millis(1));
        assert_eq!(server.state(), State::Handshaking);
        server.on_deadline(deadline);
        assert_eq!(server.state(), State::Closed);
        assert_eq!(server.error(), Some(&ConnectionError::IdleTimeout));
        assert!(flush(&mut server, deadline).is_empty());
        // Nor does a client wait longer for a server.
        assert!(client.deadline().is_some_and(|time| time <= deadline));
    }
    // Confirmed, the longer idle timeout applies.
    let (mut client, mut server) = start(&connector, &acceptor, &long, &long);
    let (_, time) = exchange(&mut client, &mut server, TIME);
    assert!(server.is_handshake_confirmed());
    assert!(
        server
            .deadline()
            .is_some_and(|deadline| deadline >= time + Duration::from_secs(59))
    );
}

/// A datagram holding a packet that `from` seals at `level` with the next packet number, 4 bytes long, and `payload` as its plaintext, padded to 1200 bytes if Initial; `flip` is XORed into its first octet before protection.
fn sealed(from: &mut Peer, level: Level, payload: &[u8], flip: u8) -> Vec<u8> {
    let size = (level == Level::Initial).then_some(DATAGRAM_SIZE);
    sealed_in(from, level, payload, flip, size)
}

/// As [`sealed`], padded to `size` bytes if given.
fn sealed_in(
    from: &mut Peer,
    level: Level,
    payload: &[u8],
    flip: u8,
    size: Option<usize>,
) -> Vec<u8> {
    let space = &mut from.spaces[index(level)];
    let packet_number = PacketNumber::new(space.next).unwrap();
    space.next += 1;
    let packet_number_size = 4;
    let mut output = vec![0; DATAGRAM_SIZE];
    let (layout, header_size) = if level == Level::OneRtt {
        let fields = ShortHeaderFields {
            destination: &from.remote_id,
            spin: false,
            key_phase: false,
            packet_number_size,
            fixed_bit: true,
        };
        (None, fields.encode(&mut output).unwrap())
    } else {
        let fields = LongHeaderFields {
            version: from.version,
            packet_type: if level == Level::Initial {
                LongPacketType::Initial
            } else {
                LongPacketType::Handshake
            },
            destination: &from.remote_id,
            source: &from.local_id,
            token: if level == Level::Initial {
                &from.token
            } else {
                &[]
            },
            packet_number_size,
            fixed_bit: true,
        };
        let layout = fields.encode(&mut output).unwrap();
        (Some(layout), layout.packet_number_offset())
    };
    let payload_start = header_size + packet_number_size;
    output[payload_start..payload_start + payload.len()].copy_from_slice(payload);
    output.truncate(size.unwrap_or(payload_start + payload.len() + TAG_SIZE));
    if let Some(layout) = layout {
        let size = output.len() - header_size;
        layout.set_length(&mut output, size).unwrap();
    }
    output[0] ^= flip;
    from.crypto
        .seal(level, packet_number, header_size, &mut output)
        .unwrap();
    output
}

/// Sends `frames` from `from` in a packet at `level`, which `to` receives.
fn inject(from: &mut Peer, to: &mut Peer, level: Level, frames: &[u8], time: Duration) {
    to.receive(owned(&sealed(from, level, frames, 0)), time);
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
        // CRYPTO data too far beyond what the session has read.
        (
            &[0x06, 0x80, 0x00, 0x80, 0x00, 0x01, 0xaa],
            TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
            0x06,
        ),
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
    let datagrams = flush(&mut server, time);
    assert_eq!(datagrams.len(), 1);
    // In a datagram padded to 1200 bytes (§8.2.2).
    assert_eq!(datagrams[0].len(), DATAGRAM_SIZE);
    assert_eq!(server.path_response, None);
    client.receive(owned(&datagrams[0]), time);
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
    for datagram in flush(&mut server, TIME) {
        client.receive(owned(&datagram), TIME);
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
    // Streams are carried.
    let streams = TransportParameters {
        initial_max_streams_bidi: 1,
        initial_max_streams_uni: 1,
        ..parameters
    };
    assert!(connect(Version::V1, &streams, &original).is_ok());
    for parameters in [
        TransportParameters {
            retry_source_connection_id: Some(id(4)),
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
    let datagrams = TransportParameters {
        max_datagram_frame_size: Some(1200),
        ..parameters
    };
    let preferred = TransportParameters {
        preferred_address: Some(PreferredAddress {
            ipv4: Some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443)),
            ipv6: None,
            connection_id: id(9),
            stateless_reset_token: [0; 16],
        }),
        ..parameters
    };
    for parameters in [datagrams, preferred] {
        assert_eq!(
            refused(Connection::accept(
                &acceptor,
                &long_header(&first),
                &parameters,
                id(SERVER_ID),
                None,
                TIME
            )),
            io::ErrorKind::InvalidInput
        );
    }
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

#[test]
fn the_rest_of_a_datagram_that_does_not_parse_is_dropped() {
    let (mut client, mut server, time) = established();
    let mut truncated = vec![0xc0, 0, 0, 0, 1, 8];
    truncated.extend([CLIENT_ID; 8]);
    truncated.push(8);
    truncated.extend([SERVER_ID; 8]);
    for datagram in [
        // A long header cut short; one of another version; an Initial packet cut short after its header.
        vec![0x80],
        vec![0xc0, 0, 0, 0, 5, 0, 0],
        truncated,
    ] {
        client.receive(owned(&datagram), time);
    }
    // A packet of another version ends the datagram, and the PING after it is not read.
    let largest = client.spaces[2].received.largest();
    let mut datagram = vec![0xc0, 0, 0, 0, 5, 0, 0];
    datagram.extend(sealed(&mut server, Level::OneRtt, &[0x01], 0));
    client.receive(owned(&datagram), time);
    assert_eq!(client.spaces[2].received.largest(), largest);
    assert_eq!(client.error(), None);
}

#[test]
fn a_packet_without_the_fixed_bit_is_dropped_unless_the_quic_bit_is_greased() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let greased = TransportParameters {
        grease_quic_bit: true,
        ..defaults
    };
    // A long header's fixed bit is not protected; the server drops its Initial packets before opening them.
    let mut client = connect(&connector, &defaults);
    let mut first = flush(&mut client, TIME);
    for datagram in &mut first {
        datagram[0] &= !0x40;
    }
    let server = accept(&acceptor, &mut first, None);
    assert_eq!(server.spaces[0].received.largest(), None);
    // A client that does not grease drops a short header without it, and a server that greases takes one.
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &greased);
    exchange(&mut client, &mut server, TIME);
    let largest = server.spaces[2].received.largest();
    inject(&mut client, &mut server, Level::OneRtt, &[0x01], TIME);
    assert!(server.spaces[2].received.largest() > largest);
    let largest = client.spaces[2].received.largest();
    let datagram = sealed(&mut server, Level::OneRtt, &[0x01], 0x40);
    client.receive(owned(&datagram), TIME);
    assert_eq!(client.spaces[2].received.largest(), largest);
    let datagram = sealed(&mut client, Level::OneRtt, &[0x01], 0x40);
    server.receive(owned(&datagram), TIME);
    assert!(server.spaces[2].received.largest() > largest);
    assert_eq!((client.error(), server.error()), (None, None));
}

#[test]
fn a_duplicate_packet_is_not_processed_again() {
    let (mut client, mut server, time) = established();
    let datagram = sealed(&mut client, Level::OneRtt, &[0x01], 0);
    server.receive(owned(&datagram.clone()), time);
    let (_, time) = exchange(&mut client, &mut server, time);
    // Acknowledged once, and not again.
    server.receive(owned(&datagram.clone()), time);
    assert_eq!(server.deadline(), None);
    assert!(flush(&mut server, time + Duration::from_secs(1)).is_empty());
}

#[test]
fn a_packet_with_reserved_bits_or_without_frames_closes_the_connection() {
    for (payload, flip) in [(&[0x01][..], 0x08), (&[][..], 0)] {
        let (mut client, mut server, time) = established();
        let datagram = sealed(&mut client, Level::OneRtt, payload, flip);
        server.receive(owned(&datagram), time);
        assert_eq!(
            local_error(&server),
            Some((TransportErrorCode::PROTOCOL_VIOLATION, Some(0)))
        );
    }
}

#[test]
fn handshake_data_left_behind_when_the_session_moves_on_closes_the_connection() {
    let (connector, acceptor) = providers();
    let mut client = connect(&connector, &TransportParameters::default());
    let mut first = flush(&mut client, TIME);
    // A CRYPTO frame beyond the ClientHello, which the server buffers and never reads.
    let mut frame = vec![0x06, 0x80, 0, 0, 0];
    frame[1..5].copy_from_slice(
        &(0x8000_0000 | (client.spaces[0].crypto.len() as u32 + 10)).to_be_bytes(),
    );
    frame.extend([0x01, 0xaa]);
    let mut server = Connection::accept(
        &acceptor,
        &long_header(&first[0]),
        &TransportParameters::default(),
        id(SERVER_ID),
        None,
        TIME,
    )
    .unwrap();
    server.receive(owned(&sealed(&mut client, Level::Initial, &frame, 0)), TIME);
    for datagram in &mut first {
        server.receive(owned(datagram), TIME);
    }
    assert_eq!(
        local_error(&server),
        Some((TransportErrorCode::PROTOCOL_VIOLATION, Some(0)))
    );
}

#[test]
fn a_client_without_an_identifier_may_not_issue_more() {
    let (connector, acceptor) = providers();
    let empty = ConnectionId::new(&[]).unwrap();
    let defaults = TransportParameters::default();
    let mut client = Connection::connect(
        &connector,
        "localhost",
        Version::V1,
        &defaults,
        empty,
        id(ORIGINAL_DESTINATION),
        TIME,
    )
    .unwrap();
    let mut first = flush(&mut client, TIME);
    let mut server = accept(&acceptor, &mut first, None);
    exchange(&mut client, &mut server, TIME);
    assert!(client.is_handshake_confirmed() && server.is_handshake_confirmed());
    assert_eq!(server.remote_id, empty);
    let mut frame = vec![0x18, 0x01, 0x00, 0x08];
    frame.extend([5; 8]);
    frame.extend([0; 16]);
    inject(&mut client, &mut server, Level::OneRtt, &frame, TIME);
    assert_eq!(
        local_error(&server),
        Some((TransportErrorCode::PROTOCOL_VIOLATION, Some(0x18)))
    );
}

#[test]
fn a_server_refuses_a_client_whose_source_is_not_its_initial_source() {
    let (connector, acceptor) = providers();
    let mut client = connect(&connector, &TransportParameters::default());
    client.local_id = id(9);
    let mut first = flush(&mut client, TIME);
    let server = accept(&acceptor, &mut first, None);
    assert_eq!(
        local_error(&server),
        Some((TransportErrorCode::TRANSPORT_PARAMETER_ERROR, Some(0)))
    );
}

#[test]
fn after_a_peer_key_update_the_previous_keys_go_three_probe_timeouts_later() {
    let (mut client, mut server, time) = established();
    // A key update needs an acknowledged packet of the current phase.
    assert!(!client.crypto.update_keys());
    inject(&mut client, &mut server, Level::OneRtt, &[0x01], time);
    let (_, time) = exchange(&mut client, &mut server, time);
    assert!(client.crypto.update_keys());
    inject(&mut client, &mut server, Level::OneRtt, &[0x01], time);
    let until = time + 3 * CONFIRMED_PROBE_TIMEOUT;
    assert_eq!(server.previous_keys_until, Some(until));
    let (_, time) = exchange(&mut client, &mut server, time);
    assert_eq!(server.deadline(), Some(until));
    server.on_deadline(until - Duration::from_millis(1));
    assert_eq!(server.previous_keys_until, Some(until));
    server.on_deadline(until);
    assert_eq!(server.previous_keys_until, None);
    assert_eq!(server.deadline(), None);
    inject(&mut client, &mut server, Level::OneRtt, &[0x01], time);
    assert_eq!(server.error(), None);
}

#[test]
fn a_space_out_of_packet_numbers_sends_nothing() {
    let (mut client, _, time) = established();
    client.spaces[2].next = PacketNumber::MAX.value() + 1;
    client.close(VarInt::from_u32(1), b"", time);
    assert!(flush(&mut client, time).is_empty());
}

#[test]
fn a_server_sends_no_more_than_its_allowance_however_small() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    // A server with its first flight to send, closing or not, and one with an acknowledgment and a PATH_RESPONSE due.
    for case in 0..3 {
        for allowance in 0..120 {
            let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
            let mut time = TIME;
            match case {
                0 => {}
                1 => server.close(VarInt::from_u32(1), b"a reason", TIME),
                _ => {
                    (_, time) = exchange(&mut client, &mut server, TIME);
                    let mut challenge = vec![0x1a];
                    challenge.extend([7; PATH_DATA_SIZE]);
                    inject(&mut client, &mut server, Level::OneRtt, &challenge, time);
                    time += Duration::from_millis(25);
                    server.address_validated = false;
                }
            }
            server.sent_size = 3 * server.received_size - allowance;
            let sent: usize = flush(&mut server, time).iter().map(Vec::len).sum();
            assert!(sent as u64 <= allowance, "{case} {allowance}: {sent}");
            // What the limit holds back sets no deadline, which would have passed already.
            assert!(server.deadline().is_none_or(|deadline| deadline > time));
        }
    }
}

#[test]
fn a_packet_too_small_for_header_protection_is_padded() {
    let (mut client, mut server, time) = established();
    // Once the server has acknowledged all it received, so that the packet carries no ACK frame.
    inject(&mut client, &mut server, Level::OneRtt, &[0x01], time);
    let (_, time) = exchange(&mut client, &mut server, time);
    assert!(!server.spaces[2].received.has_unacknowledged());
    server.handshake_done_pending = true;
    let datagrams = flush(&mut server, time);
    // HANDSHAKE_DONE alone, after a 1-byte packet number, and PADDING to the end of the sample.
    assert_eq!(datagrams.len(), 1);
    assert_eq!(datagrams[0].len(), 1 + 8 + PROTECTED_SIZE_LOWER_LIMIT);
    client.receive(owned(&datagrams[0]), time);
    assert_eq!(client.error(), None);
    assert!(client.spaces[2].received.has_unacknowledged());
    // No packet with less room than that.
    server.handshake_done_pending = true;
    server.address_validated = false;
    server.sent_size = 3 * server.received_size - (1 + 8 + PROTECTED_SIZE_LOWER_LIMIT as u64 - 1);
    assert!(flush(&mut server, time).is_empty());
    server.sent_size -= 1;
    assert_eq!(flush(&mut server, time).len(), 1);
}

#[test]
fn a_failed_handshake_closes_with_the_tls_alert() {
    let (connector, acceptor) = providers();
    let mut client = Connection::connect(
        &connector,
        "elsewhere.localhost",
        Version::V1,
        &TransportParameters::default(),
        id(CLIENT_ID),
        id(ORIGINAL_DESTINATION),
        TIME,
    )
    .unwrap();
    let mut first = flush(&mut client, TIME);
    let mut server = accept(&acceptor, &mut first, None);
    exchange(&mut client, &mut server, TIME);
    let Some((code, Some(0x06))) = local_error(&client) else {
        panic!("{:?}", client.error());
    };
    assert_eq!(code.0 & !0xff, 0x100, "{code:?}");
    assert_eq!(server.state(), State::Draining);
}

#[test]
fn a_provider_that_fails_fails_the_constructors() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let mut client = connect(&connector, &defaults);
    let first = flush(&mut client, TIME);
    let accept = || {
        Connection::accept(
            &acceptor,
            &long_header(&first[0]),
            &defaults,
            id(SERVER_ID),
            None,
            TIME,
        )
        .is_err()
    };
    let connect = || {
        Connection::connect(
            &connector,
            "localhost",
            Version::V1,
            &defaults,
            id(CLIENT_ID),
            id(ORIGINAL_DESTINATION),
            TIME,
        )
        .is_err()
    };
    connector.faults().start = true;
    acceptor.faults().start = true;
    assert!(connect() && accept());
    connector.faults().start = false;
    acceptor.faults().start = false;
    connector.faults().initial_keys = true;
    acceptor.faults().initial_keys = true;
    assert!(connect() && accept());
}

#[test]
fn a_provider_that_fails_fails_a_retry() {
    let (connector, acceptor) = providers();
    let mut tokens = RetryTokens::new(
        acceptor.inner.clone(),
        &mut SystemRandom,
        Duration::from_secs(10),
    )
    .unwrap();
    let mut client = connect(&connector, &TransportParameters::default());
    let first = flush(&mut client, TIME);
    let mut output = [0; DATAGRAM_SIZE];
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
    let retry = tokens
        .retry(
            &mut SystemRandom,
            &long_header(&first[0]),
            &id(4),
            address,
            TIME,
            &mut output,
        )
        .unwrap();
    connector.faults().retry_tag = true;
    assert!(client.receive_retry(&connector, retry).is_err());
    connector.faults().retry_tag = false;
    connector.faults().initial_keys = true;
    assert!(client.receive_retry(&connector, retry).is_err());
    assert_eq!(client.retry_source, None);
}

#[test]
fn packets_that_fail_to_open_beyond_the_integrity_limit_close_the_connection() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let mut client = connect(&connector, &defaults);
    let first = flush(&mut client, TIME);
    let mut server = accept(&acceptor, &mut first.clone(), None);
    let forged = || {
        let mut forged = first[1].clone();
        *forged.last_mut().unwrap() ^= 1;
        forged
    };
    server.receive(owned(&forged()), TIME);
    assert_eq!(server.error(), None);
    acceptor.faults().integrity_limit = Some(1);
    server.receive(owned(&forged()), TIME);
    assert_eq!(
        local_error(&server),
        Some((TransportErrorCode::AEAD_LIMIT_REACHED, Some(0)))
    );
}

#[test]
fn a_packet_that_does_not_seal_closes_the_connection_silently() {
    let (connector, _) = providers();
    let mut client = connect(&connector, &TransportParameters::default());
    connector.faults().seal = true;
    assert!(flush(&mut client, TIME).is_empty());
    assert_eq!(client.state(), State::Closed);
    assert_eq!(
        local_error(&client),
        Some((TransportErrorCode::AEAD_LIMIT_REACHED, Some(0)))
    );
}

#[test]
fn transport_parameters_that_do_not_parse_close_the_connection() {
    for client_sends in [false, true] {
        let (connector, acceptor) = providers();
        // A parameter whose size runs past the end.
        let parameters = Some(vec![0x01, 0x08, 0x00]);
        if client_sends {
            connector.faults().parameters = parameters;
        } else {
            acceptor.faults().parameters = parameters;
        }
        let defaults = TransportParameters::default();
        let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
        exchange(&mut client, &mut server, TIME);
        let receiver = if client_sends { &server } else { &client };
        assert_eq!(
            local_error(receiver),
            Some((TransportErrorCode::TRANSPORT_PARAMETER_ERROR, Some(0)))
        );
    }
}

#[test]
fn a_server_drops_initial_packets_in_small_datagrams_and_a_client_those_with_tokens() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    let largest = server.spaces[0].received.largest();
    let small = sealed_in(
        &mut client,
        Level::Initial,
        &[0x01],
        0,
        Some(DATAGRAM_SIZE - 1),
    );
    server.receive(owned(&small), TIME);
    assert_eq!(server.spaces[0].received.largest(), largest);
    server.receive(
        owned(&sealed(&mut client, Level::Initial, &[0x01], 0)),
        TIME,
    );
    assert!(server.spaces[0].received.largest() > largest);
    // The client, with the server's first flight, still has its Initial keys.
    for datagram in flush(&mut server, TIME) {
        client.receive(owned(&datagram), TIME);
    }
    let largest = client.spaces[0].received.largest();
    server.token = vec![9];
    client.receive(
        owned(&sealed(&mut server, Level::Initial, &[0x01], 0)),
        TIME,
    );
    assert_eq!(client.spaces[0].received.largest(), largest);
    server.token = Vec::new();
    client.receive(
        owned(&sealed(&mut server, Level::Initial, &[0x01], 0)),
        TIME,
    );
    assert!(client.spaces[0].received.largest() > largest);
}

#[test]
fn an_ack_may_acknowledge_only_packets_sent() {
    let ack = |largest: u64| vec![0x02, 0x40 | (largest >> 8) as u8, largest as u8, 0, 0, 0];
    let (mut client, mut server, time) = established();
    let next = server.spaces[2].next;
    inject(
        &mut client,
        &mut server,
        Level::OneRtt,
        &ack(next - 1),
        time,
    );
    assert_eq!(server.error(), None);
    inject(&mut client, &mut server, Level::OneRtt, &ack(next), time);
    assert_eq!(
        local_error(&server),
        Some((TransportErrorCode::PROTOCOL_VIOLATION, Some(0x02)))
    );
}

#[test]
fn a_client_frees_its_initial_handshake_data_with_its_first_handshake_packet() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    for datagram in flush(&mut server, TIME) {
        client.receive(owned(&datagram), TIME);
    }
    assert!(client.spaces[0].crypto.capacity() > 0);
    let sent = flush(&mut client, TIME);
    assert!(!sent.is_empty());
    // Its handshake is not yet confirmed, which would free it too.
    assert!(!client.is_handshake_confirmed());
    assert!(!client.crypto.has_keys(Level::Initial));
    assert_eq!(client.spaces[0].crypto.capacity(), 0);
}

#[test]
fn a_ping_waits_for_a_1rtt_packet() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let mut client = connect(&connector, &defaults);
    client.ping();
    // Its Initial packets leave it waiting; the first 1-RTT packet carries it.
    let mut first = flush(&mut client, TIME);
    assert!(client.ping_pending);
    let mut server = accept(&acceptor, &mut first, None);
    exchange(&mut client, &mut server, TIME);
    assert!(!client.ping_pending);
}

#[test]
fn an_ack_alone_in_a_whole_datagram_leaves_nothing_due_though_it_lists_too_few_ranges() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    for datagram in flush(&mut server, TIME) {
        client.receive(owned(&datagram), TIME);
    }
    // A server Initial packet lost makes two ranges, and a token as long as a Retry may carry leaves room for one.
    server.spaces[0].next += 1;
    client.receive(
        owned(&sealed(&mut server, Level::Initial, &[0x01], 0)),
        TIME,
    );
    client.token = vec![0xaa; 1150];
    let mut sent = 0;
    let mut output = [0; DATAGRAM_SIZE];
    while client.send(&mut output, TIME).is_some() {
        sent += 1;
        assert!(sent < 10, "send never returns None");
    }
    assert!(!client.spaces[0].received.has_unacknowledged());
    assert!(client.deadline().is_none_or(|deadline| deadline > TIME));
}

#[test]
fn a_ping_is_acknowledged_and_restarts_the_idle_timeout_once() {
    let (connector, acceptor) = providers();
    let parameters = TransportParameters {
        max_idle_timeout: 5_000,
        ..TransportParameters::default()
    };
    let (mut client, mut server) = start(&connector, &acceptor, &parameters, &parameters);
    let (_, time) = exchange(&mut client, &mut server, TIME);
    let second = Duration::from_secs(1);
    // Only the first ack-eliciting packet since one was processed restarts it.
    client.ping();
    let first = flush(&mut client, time + second);
    assert_eq!(first.len(), 1);
    client.ping();
    assert_eq!(flush(&mut client, time + 2 * second).len(), 1);
    assert_eq!(client.deadline(), Some(time + 6 * second));
    // The server acknowledges it.
    server.receive(owned(&first[0]), time + second);
    let (_, end) = exchange(&mut client, &mut server, time + second);
    assert!(end > time + second);
    assert_eq!(
        client.spaces[2]
            .largest_acknowledged
            .map(PacketNumber::value),
        Some(client.spaces[2].next - 2)
    );
}

#[test]
fn a_reason_too_long_for_a_datagram_is_cut_to_fit() {
    let (mut client, mut server, time) = established();
    client.close(VarInt::from_u32(9), &[b'x'; 2000], time);
    let datagrams = flush(&mut client, time);
    assert_eq!(datagrams.len(), 1);
    server.receive(owned(&datagrams[0]), time);
    let Some(ConnectionError::Remote(close)) = server.error() else {
        panic!("{:?}", server.error());
    };
    assert!(
        close.reason.len() > 1100 && close.reason.len() < 1200,
        "{}",
        close.reason.len()
    );
}

#[test]
fn an_ack_with_less_room_than_a_whole_datagram_leaves_what_it_left_out_due() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    // After an Initial packet that takes most of the datagram: a client's Handshake packet.
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    for datagram in flush(&mut server, TIME) {
        client.receive(owned(&datagram), TIME);
    }
    for _ in 0..12 {
        server.spaces[1].next += 1;
        client.receive(
            owned(&sealed(&mut server, Level::Handshake, &[0x01], 0)),
            TIME,
        );
    }
    // A token that leaves the Handshake packet room for some of its ranges.
    client.token = vec![0xaa; 1092];
    let mut output = [0; DATAGRAM_SIZE];
    let size = client.send(&mut output, TIME).unwrap();
    let handshake = &client.spaces[1];
    assert!(handshake.next > 0, "a Handshake packet was sent");
    assert!(handshake.received.has_unacknowledged());
    // It carried an ACK frame, which the server reads.
    assert_eq!(server.spaces[1].largest_acknowledged, None);
    server.receive(owned(&output[..size]), TIME);
    assert!(server.spaces[1].largest_acknowledged.is_some());
    // With no room left for the Handshake packet at all, its acknowledgment waits for the next datagram.
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    for datagram in flush(&mut server, TIME) {
        client.receive(owned(&datagram), TIME);
    }
    client.token = vec![0xaa; 1120];
    client.send(&mut output, TIME).unwrap();
    assert_eq!(client.spaces[1].next, 0);
    assert!(client.spaces[1].received.has_unacknowledged());
    // A server whose allowance fits no packet keeps its acknowledgment due until it may send.
    let (_, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    server.sent_size = 3 * server.received_size - 10;
    assert!(server.send(&mut output, TIME).is_none());
    assert!(server.spaces[0].received.has_unacknowledged());
    // Under the amplification limit: a server's Initial packet.
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    for _ in 0..12 {
        client.spaces[0].next += 1;
        server.receive(
            owned(&sealed(&mut client, Level::Initial, &[0x01], 0)),
            TIME,
        );
    }
    server.sent_size = 3 * server.received_size - 64;
    let next = server.spaces[0].next;
    assert!(server.send(&mut output, TIME).is_some());
    assert_eq!(server.spaces[0].next, next + 1);
    assert!(server.spaces[0].received.has_unacknowledged());
}

#[test]
fn an_ack_that_no_whole_datagram_fits_stops_being_due() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let (mut client, mut server) = start(&connector, &acceptor, &defaults, &defaults);
    // A token too long for an Initial packet, and a PING from the server that calls for an acknowledgment at once.
    client.token = vec![0xaa; 1300];
    client.receive(
        owned(&sealed(&mut server, Level::Initial, &[0x01], 0)),
        TIME,
    );
    assert!(client.deadline().is_some_and(|deadline| deadline <= TIME));
    assert!(flush(&mut client, TIME).is_empty());
    assert!(client.deadline().is_none_or(|deadline| deadline > TIME));
    // The same with no packet numbers left.
    let (mut client, mut server, time) = established();
    client.spaces[2].next = PacketNumber::MAX.value() + 1;
    inject(&mut server, &mut client, Level::OneRtt, &[0x01, 0x01], time);
    let due = time + Duration::from_secs(1);
    assert!(client.deadline().is_some_and(|deadline| deadline <= due));
    assert!(flush(&mut client, due).is_empty());
    assert!(client.deadline().is_none_or(|deadline| deadline > due));
}

#[test]
fn a_client_and_a_server_complete_a_handshake_of_version_2() {
    let (connector, acceptor) = providers();
    let defaults = TransportParameters::default();
    let mut client = Connection::connect(
        &connector,
        "localhost",
        Version::V2,
        &defaults,
        id(CLIENT_ID),
        id(ORIGINAL_DESTINATION),
        TIME,
    )
    .unwrap();
    let mut first = flush(&mut client, TIME);
    let mut server = accept(&acceptor, &mut first, None);
    exchange(&mut client, &mut server, TIME);
    for peer in [&client, &server] {
        assert!(peer.is_handshake_confirmed());
        assert_eq!(peer.error(), None);
    }
}
