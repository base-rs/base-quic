// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::connection::{ConnectionError, State};
use crate::support::{self, faulty::Faulty, owned};
use crate::tls::{QuicConnect, QuicConnection};
use crate::wire::{
    Codepoint, ConnectionIdCodec, ConnectionIdCodecs, IssueError, LongHeader, Remaining,
    RoutingConfiguration, ServerId, ServerIdProtection, VersionNegotiation,
};
use base_endpoint::tls::{Acceptor, Connector};
use std::net::Ipv4Addr;

type Peer = Connection<Faulty<QuicConnection>>;
type Server = Endpoint<Faulty<Acceptor>, Sequence>;

const TIME: Duration = Duration::from_secs(10);
const LIFETIME: Duration = Duration::from_secs(10);
/// A wall-clock time after the generator's epoch, before its first tick starts.
const SYSTEM: Duration = ConnectionIdGenerator::EPOCH
    .checked_add(Duration::from_secs(100))
    .unwrap();

/// A random source that repeats for the same seed.
#[derive(Clone)]
struct Sequence(u64);

impl RandomSource for Sequence {
    fn fill(&mut self, output: &mut [u8]) {
        for byte in output {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = self.0 as u8;
        }
    }
}

fn address() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 50_000))
}

fn id(byte: u8) -> ConnectionId {
    ConnectionId::new(&[byte; 8]).unwrap()
}

const CLIENT_ID: u8 = 1;
const ORIGINAL_DESTINATION: u8 = 2;

/// A generator of Base's default configuration from `seed`, and the wall-clock time its first tick starts, when it first issues.
fn generator(seed: u64) -> (ConnectionIdGenerator, Duration) {
    let codec = ConnectionIdCodec::new(RoutingConfiguration::encrypted(
        Codepoint::new(1).unwrap(),
        [7; 16],
    ))
    .unwrap();
    let mut generator = ConnectionIdGenerator::new(
        codec,
        ServerId::new(&[0, 0, 1]).unwrap(),
        SYSTEM,
        &mut Sequence(seed),
    )
    .unwrap();
    match generator.issue(&[], SYSTEM, &mut Sequence(seed)) {
        Err(IssueError::NotBefore(start)) => (generator, start),
        other => panic!("a generator waits for its first tick, not {other:?}"),
    }
}

/// A server's endpoint and the connections it accepted, at their handles' indexes.
struct Host {
    endpoint: Server,
    connections: Vec<Option<Box<Peer>>>,
}

/// What a host did with a datagram.
#[derive(Debug, Eq, PartialEq)]
enum Outcome {
    Connection(Handle),
    Accepted(Handle),
    Answer(Vec<u8>),
    Dropped,
}

impl Host {
    fn new(validation: AddressValidation) -> (Faulty<Connector>, Self, Timestamp) {
        let (generator, start) = generator(2);
        Self::with_generator(validation, generator, start)
    }

    /// A host whose endpoint issues identifiers from `generator`, at the wall-clock `start`.
    fn with_generator(
        validation: AddressValidation,
        generator: ConnectionIdGenerator,
        start: Duration,
    ) -> (Faulty<Connector>, Self, Timestamp) {
        let (connector, acceptor) = support::providers();
        let tokens = RetryTokens::new(Faulty::new(acceptor), &mut Sequence(1), LIFETIME).unwrap();
        let endpoint = Endpoint::new(
            tokens,
            generator,
            Sequence(3),
            TransportParameters::default(),
            validation,
            &[],
        )
        .unwrap();
        let host = Self {
            endpoint,
            connections: Vec::new(),
        };
        let time = Timestamp {
            monotonic: TIME,
            system: start,
        };
        (Faulty::new(connector), host, time)
    }

    /// Passes `datagram` from `address` to the endpoint, and on to the connection it routes to.
    fn receive(&mut self, datagram: &[u8], address: SocketAddr, time: Timestamp) -> Outcome {
        let mut datagram = datagram.to_vec();
        let mut output = [0; DATAGRAM_SIZE];
        let received = self
            .endpoint
            .receive(&mut datagram, address, time, &mut output);
        let shown = format!("{received:?}");
        match received {
            Received::Connection(handle) => {
                assert_eq!(shown, format!("Connection({handle:?})"));
                self.connection(handle)
                    .receive(owned(&datagram), time.monotonic);
                Outcome::Connection(handle)
            }
            Received::Accepted(handle, connection) => {
                assert_eq!(shown, format!("Accepted({handle:?}, ..)"));
                if self.connections.len() <= handle.index() {
                    self.connections.resize_with(handle.index() + 1, || None);
                }
                assert!(self.connections[handle.index()].is_none());
                self.connections[handle.index()] = Some(connection);
                Outcome::Accepted(handle)
            }
            Received::Answer(range) => {
                assert_eq!(shown, format!("Answer({range:?})"));
                assert!(range.len() <= datagram.len(), "an answer that amplifies");
                Outcome::Answer(output[range].to_vec())
            }
            Received::Dropped => {
                assert_eq!(shown, "Dropped");
                Outcome::Dropped
            }
        }
    }

    fn connection(&mut self, handle: Handle) -> &mut Peer {
        self.connections[handle.index()].as_mut().unwrap()
    }

    /// Discards the connection with `handle`.
    fn remove(&mut self, handle: Handle) {
        self.connections[handle.index()] = None;
        self.endpoint.remove(handle);
    }
}

fn connect_to(connector: &Faulty<Connector>, original_destination: ConnectionId) -> Peer {
    Connection::connect(
        connector,
        "localhost",
        Version::V1,
        &TransportParameters::default(),
        id(CLIENT_ID),
        original_destination,
        TIME,
    )
    .unwrap()
}

fn connect(connector: &Faulty<Connector>) -> Peer {
    connect_to(connector, id(ORIGINAL_DESTINATION))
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

/// The count of datagrams of a client's first flight.
fn flush_size(connector: &Faulty<Connector>) -> usize {
    flush(&mut connect(connector), TIME).len()
}

/// Passes a datagram to `client`, as a Retry if it is one.
fn deliver(client: &mut Peer, connector: &Faulty<Connector>, datagram: Vec<u8>) {
    if !client.receive_retry(connector, &datagram).unwrap() {
        client.receive(owned(&datagram), TIME);
    }
}

/// Lets `client` and `host` exchange datagrams until neither has more to send, returning what the host did with each of the client's.
fn exchange(
    client: &mut Peer,
    connector: &Faulty<Connector>,
    host: &mut Host,
    time: Timestamp,
) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    for _ in 0..40 {
        let mut replies = Vec::new();
        let from_client = flush(client, time.monotonic);
        for datagram in &from_client {
            let outcome = host.receive(datagram, address(), time);
            if let Outcome::Answer(answer) = &outcome {
                replies.push(answer.clone());
            }
            outcomes.push(outcome);
        }
        for connection in host.connections.iter_mut().flatten() {
            replies.extend(flush(connection, time.monotonic));
        }
        if from_client.is_empty() && replies.is_empty() {
            return outcomes;
        }
        for reply in replies {
            deliver(client, connector, reply);
        }
    }
    panic!("an exchange that never ends");
}

/// The long header of a datagram's first packet.
fn long_header(datagram: &[u8]) -> LongHeader<'_> {
    match Header::parse(datagram, |_| None).unwrap() {
        Header::Long(header) => header,
        Header::Short(_) => panic!("a long header"),
    }
}

/// A long-header packet of `packet_type` with these identifiers and token and a zero payload, in a datagram padded to `size`.
fn crafted(packet_type: LongPacketType, destination: &[u8], token: &[u8], size: usize) -> Vec<u8> {
    let mut datagram = vec![0; size];
    let layout = LongHeaderFields {
        version: Version::V1,
        packet_type,
        destination,
        source: &[9; 4],
        token,
        packet_number_size: 1,
        fixed_bit: true,
    }
    .encode(&mut datagram)
    .unwrap();
    layout.set_length(&mut datagram, 100).unwrap();
    datagram
}

/// `datagram` with its first packet's Length field, of two bytes, set to `length`.
fn with_length(datagram: &[u8], length: u16) -> Vec<u8> {
    let at = LongPacket::parse(long_header(datagram))
        .unwrap()
        .packet_number_offset()
        - 2;
    let mut changed = datagram.to_vec();
    changed[at..at + 2].copy_from_slice(&(0x4000 | length).to_be_bytes());
    changed
}

fn assert_established(client: &Peer, server: &Peer) {
    assert_eq!(client.state(), State::Established);
    assert!(client.is_handshake_confirmed());
    assert_eq!(server.state(), State::Established);
}

#[test]
fn validates_an_address_then_accepts_and_routes() {
    let (connector, mut host, time) = Host::new(AddressValidation::Always);
    let mut client = connect(&connector);
    let outcomes = exchange(&mut client, &connector, &mut host, time);
    // Each datagram of the first ClientHello is answered with a Retry, from an unroutable identifier of its own; the client follows the first, and the connection has one from the generator.
    let first_size = flush_size(&connector);
    assert!(first_size > 1, "a ClientHello of one datagram tests less");
    let Outcome::Answer(retry) = &outcomes[0] else {
        panic!("a Retry, not {:?}", outcomes[0]);
    };
    let retry_source = ConnectionId::new(long_header(retry).source()).unwrap();
    assert_eq!(retry_source.len(), 12);
    assert_eq!(retry_source[0], 0b111 << 5 | 11);
    let Outcome::Answer(other_retry) = &outcomes[1] else {
        panic!("a Retry, not {:?}", outcomes[1]);
    };
    assert_ne!(long_header(other_retry).source(), &*retry_source);
    assert!(
        outcomes[..first_size]
            .iter()
            .all(|outcome| matches!(outcome, Outcome::Answer(_)))
    );
    assert_eq!(outcomes[first_size], Outcome::Accepted(Handle(0)));
    assert!(
        outcomes[first_size + 1..]
            .iter()
            .all(|outcome| *outcome == Outcome::Connection(Handle(0)))
    );
    let server = host.connections[0].as_ref().unwrap();
    assert_established(&client, server);
    assert_ne!(server.local_id(), &retry_source);
    assert!(
        host.endpoint
            .generator
            .codec()
            .decode(server.local_id())
            .is_some()
    );
    assert_eq!(host.endpoint.connection_count(), 1);
    assert!(format!("{:?}", host.endpoint).contains("connection_count: 1"));

    // A 1-RTT packet routes by its short header.
    client.ping();
    let ping = flush(&mut client, TIME).remove(0);
    assert_eq!(
        host.receive(&ping, address(), time),
        Outcome::Connection(Handle(0))
    );

    // Once the connection is removed, its packets are dropped, and removing it again changes nothing.
    host.remove(Handle(0));
    host.endpoint.remove(Handle(0));
    host.endpoint.remove(Handle(7));
    assert_eq!(host.endpoint.connection_count(), 0);
    assert_eq!(host.receive(&ping, address(), time), Outcome::Dropped);
}

/// The endpoint's identifiers may be as short as the 8 bytes a client's must be, the fewest a generator issues, of a 1-byte server identifier and a 6-byte nonce.
#[test]
fn validates_an_address_with_the_shortest_identifiers() {
    let codec = ConnectionIdCodec::new(RoutingConfiguration {
        codepoint: Codepoint::new(2).unwrap(),
        server_id_size: 1,
        nonce_size: 6,
        server_use_size: 0,
        self_described_size: false,
        protection: ServerIdProtection::ClearText,
    })
    .unwrap();
    let generator = ConnectionIdGenerator::new(
        codec,
        ServerId::new(&[9]).unwrap(),
        SYSTEM,
        &mut Sequence(4),
    )
    .unwrap();
    let (connector, mut host, time) =
        Host::with_generator(AddressValidation::Always, generator, SYSTEM);
    let mut client = connect(&connector);
    let outcomes = exchange(&mut client, &connector, &mut host, time);
    assert!(
        outcomes.contains(&Outcome::Accepted(Handle(0))),
        "{outcomes:?}"
    );
    let server = host.connections[0].as_ref().unwrap();
    assert_established(&client, server);
    assert_eq!(server.local_id().len(), 8);
    // An identifier that short from a client, without a token, is dropped.
    let short = crafted(LongPacketType::Initial, &[3; 7], &[], DATAGRAM_SIZE);
    assert_eq!(host.receive(&short, address(), time), Outcome::Dropped);
}

#[test]
fn accepts_without_validation_and_routes_the_clients_identifier() {
    let (connector, mut host, time) = Host::new(AddressValidation::Never);
    let mut client = connect(&connector);
    let first = flush(&mut client, TIME);
    assert_eq!(
        host.receive(&first[0], address(), time),
        Outcome::Accepted(Handle(0))
    );
    // The rest of the ClientHello goes to its connection, by the identifier the client chose.
    for datagram in &first[1..] {
        assert_eq!(
            host.receive(datagram, address(), time),
            Outcome::Connection(Handle(0))
        );
    }
    let server = host.connection(Handle(0));
    for reply in flush(server, TIME) {
        deliver(&mut client, &connector, reply);
    }
    let outcomes = exchange(&mut client, &connector, &mut host, time);
    assert!(
        outcomes
            .iter()
            .all(|outcome| *outcome == Outcome::Connection(Handle(0)))
    );
    assert_established(&client, host.connections[0].as_ref().unwrap());

    // A second client takes another handle; once the first is removed, a third takes its handle, and the first's identifiers route nowhere.
    let mut second = connect_to(&connector, id(5));
    let first_of_second = flush(&mut second, TIME).remove(0);
    assert_eq!(
        host.receive(&first_of_second, address(), time),
        Outcome::Accepted(Handle(1))
    );
    host.remove(Handle(0));
    assert_eq!(host.endpoint.connection_count(), 1);
    assert_eq!(
        host.receive(&first[0], address(), time),
        Outcome::Accepted(Handle(0))
    );
    assert_eq!(host.endpoint.connection_count(), 2);
}

#[test]
fn answers_other_versions_with_version_negotiation() {
    let (connector, mut host, time) = Host::new(AddressValidation::Always);
    let mut client = connect(&connector);
    let mut first = flush(&mut client, TIME).remove(0);
    first[1..5].copy_from_slice(&0x1a2a_3a4a_u32.to_be_bytes());
    let Outcome::Answer(answer) = host.receive(&first, address(), time) else {
        panic!("Version Negotiation");
    };
    let negotiation = VersionNegotiation::parse(long_header(&answer)).unwrap();
    assert_eq!(negotiation.destination(), &*id(CLIENT_ID));
    assert_eq!(negotiation.source(), &*id(ORIGINAL_DESTINATION));
    assert!(negotiation.versions().eq(VERSIONS));
    // Not in a datagram too small to start a connection, nor to Version Negotiation itself.
    assert_eq!(
        host.receive(&first[..DATAGRAM_SIZE - 1], address(), time),
        Outcome::Dropped
    );
    first[1..5].fill(0);
    assert_eq!(host.receive(&first, address(), time), Outcome::Dropped);
    // An identifier longer than version 1 allows routes nowhere, and is answered too.
    let mut long = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 21];
    long.extend([3; 21]);
    long.push(0);
    long.resize(DATAGRAM_SIZE, 0);
    let Outcome::Answer(answer) = host.receive(&long, address(), time) else {
        panic!("Version Negotiation");
    };
    assert_eq!(
        VersionNegotiation::parse(long_header(&answer))
            .unwrap()
            .source(),
        &[3; 21]
    );
}

#[test]
fn a_client_ignores_version_negotiation_it_should() {
    let (connector, acceptor) = support::providers();
    let connector = Faulty::new(connector);
    let mut tokens = RetryTokens::new(acceptor, &mut Sequence(1), LIFETIME).unwrap();
    let negotiation = |destination: &[u8], source: &[u8], versions: &[Version]| {
        let mut output = [0; DATAGRAM_SIZE];
        let size =
            VersionNegotiation::encode(&mut output, destination, source, versions, 0).unwrap();
        output[..size].to_vec()
    };
    let other = [Version::reserved(0x0a0a_0a0a)];
    let ignored = [
        // Listing the client's version, as an attacker might to downgrade.
        negotiation(
            &id(CLIENT_ID),
            &id(ORIGINAL_DESTINATION),
            &[Version::V2, Version::V1],
        ),
        // For another connection.
        negotiation(&id(9), &id(ORIGINAL_DESTINATION), &other),
        negotiation(&id(CLIENT_ID), &id(9), &other),
        // Listing no versions.
        negotiation(&id(CLIENT_ID), &id(ORIGINAL_DESTINATION), &other)[..23].to_vec(),
    ];
    let mut client = connect(&connector);
    let first = flush(&mut client, TIME);
    for datagram in ignored {
        client.receive(owned(&datagram), TIME);
        assert_eq!(client.state(), State::Handshaking);
    }
    // Nor after a Retry.
    let valid = negotiation(&id(CLIENT_ID), &id(ORIGINAL_DESTINATION), &other);
    let mut output = [0; DATAGRAM_SIZE];
    let retry = tokens
        .retry(
            &mut Sequence(4),
            &long_header(&first[0]),
            &id(4),
            address(),
            TIME,
            &mut output,
        )
        .unwrap();
    assert!(client.receive_retry(&connector, retry).unwrap());
    client.receive(owned(&valid.clone()), TIME);
    assert_eq!(client.state(), State::Handshaking);

    // Nor once the server has been heard.
    let (connector, mut host, time) = Host::new(AddressValidation::Never);
    let mut client = connect(&connector);
    let first = flush(&mut client, TIME).remove(0);
    host.receive(&first, address(), time);
    for reply in flush(host.connection(Handle(0)), TIME) {
        deliver(&mut client, &connector, reply);
    }
    client.receive(owned(&valid.clone()), TIME);
    assert_eq!(client.state(), State::Handshaking);

    // A server's connection reads none, even one that answers its identifiers.
    let server_id = *host.connection(Handle(0)).local_id();
    let to_server = negotiation(&server_id, &id(ORIGINAL_DESTINATION), &other);
    host.connection(Handle(0)).receive(owned(&to_server), TIME);
    assert_eq!(host.connection(Handle(0)).state(), State::Handshaking);

    // A client that has heard nothing else gives up.
    let mut client = connect(&connector);
    flush(&mut client, TIME);
    client.receive(owned(&valid.clone()), TIME);
    assert_eq!(client.state(), State::Closed);
    assert_eq!(client.error(), Some(&ConnectionError::VersionNegotiation));
}

/// A client that followed a Retry from `host`, and the datagram that carries its token.
fn retried(connector: &Faulty<Connector>, host: &mut Host, time: Timestamp) -> (Peer, Vec<u8>) {
    let mut client = connect(connector);
    let first = flush(&mut client, TIME).remove(0);
    let Outcome::Answer(retry) = host.receive(&first, address(), time) else {
        panic!("a Retry");
    };
    deliver(&mut client, connector, retry);
    let second = flush(&mut client, TIME).remove(0);
    (client, second)
}

#[test]
fn closes_on_an_invalid_token() {
    let (connector, mut host, time) = Host::new(AddressValidation::Always);
    let (mut client, second) = retried(&connector, &mut host, time);
    let elsewhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 50_001));
    // Returned from another address, the token is refused, with a close the client reads.
    let Outcome::Answer(close) = host.receive(&second, elsewhere, time) else {
        panic!("a close");
    };
    assert_eq!(host.endpoint.connection_count(), 0);
    deliver(&mut client, &connector, close);
    assert_eq!(client.state(), State::Draining);
    let Some(ConnectionError::Remote(close)) = client.error() else {
        panic!("a close from the server, not {:?}", client.error());
    };
    assert_eq!(close.error_code, TransportErrorCode::INVALID_TOKEN.0);
    assert_eq!(close.frame_type, Some(0));

    // Not if the packet does not open, nor is too short to, nor if the provider fails.
    let mut altered = second.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(host.receive(&altered, elsewhere, time), Outcome::Dropped);
    host.endpoint.tokens.provider().faults().initial_keys = true;
    assert_eq!(host.receive(&second, elsewhere, time), Outcome::Dropped);
    let mut faults = host.endpoint.tokens.provider().faults();
    faults.initial_keys = false;
    faults.seal = true;
    drop(faults);
    assert_eq!(host.receive(&second, elsewhere, time), Outcome::Dropped);
}

/// Closes for refused tokens are limited a second by the monotonic clock: past the limit the endpoint drops the packets, until the second ends; a time less than a second before the second's start counts in it, and one further either way starts another.
#[test]
fn closes_for_refused_tokens_up_to_a_limit_a_second() {
    let (connector, mut host, time) = Host::new(AddressValidation::Always);
    let (_, second) = retried(&connector, &mut host, time);
    let elsewhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 50_001));
    let at = |offset: Duration| Timestamp {
        monotonic: time.monotonic + offset,
        ..time
    };
    let closes = |host: &mut Host, time, count| {
        for _ in 0..count {
            let received = host.receive(&second, elsewhere, time);
            assert!(matches!(received, Outcome::Answer(_)), "{received:?}");
        }
        assert_eq!(host.receive(&second, elsewhere, time), Outcome::Dropped);
    };
    assert_eq!(INVALID_TOKEN_CLOSE_LIMIT, 1000);
    host.endpoint.set_invalid_token_close_limit(3);
    // An identifier shorter than any a client or this endpoint chooses is dropped before its token is read, so it spends none of the limit.
    let token = LongPacket::parse(long_header(&second))
        .unwrap()
        .token()
        .to_vec();
    let short = crafted(LongPacketType::Initial, &[3; 7], &token, DATAGRAM_SIZE);
    assert_eq!(
        host.receive(&short, elsewhere, at(Duration::ZERO)),
        Outcome::Dropped
    );
    closes(&mut host, at(Duration::ZERO), 3);
    closes(&mut host, at(Duration::from_millis(999)), 0);
    let before = Timestamp {
        monotonic: time.monotonic - Duration::from_millis(999),
        ..time
    };
    closes(&mut host, before, 0);
    closes(&mut host, at(Duration::from_secs(1)), 3);
    // One reading far ahead holds the window no longer than a reading back.
    closes(&mut host, at(Duration::from_secs(100)), 3);
    closes(&mut host, at(Duration::from_secs(2)), 3);
    host.endpoint.set_invalid_token_close_limit(0);
    closes(&mut host, at(Duration::from_secs(5)), 0);
}

#[test]
fn drops_what_starts_no_connection() {
    let (connector, mut host, time) = Host::new(AddressValidation::Always);
    let mut client = connect(&connector);
    let first = flush(&mut client, TIME).remove(0);
    let dropped = [
        Vec::new(),
        // A short header for no connection.
        vec![0x40; 40],
        // An Initial packet in a datagram too small.
        first[..DATAGRAM_SIZE - 1].to_vec(),
        // Long headers that are not Initial, to an identifier shorter than a client's first, or that do not parse.
        crafted(LongPacketType::Handshake, &id(3), &[], DATAGRAM_SIZE),
        crafted(LongPacketType::Initial, &[3; 7], &[], DATAGRAM_SIZE),
        with_length(&first, 0x3fff),
    ];
    for datagram in &dropped {
        assert_eq!(host.receive(datagram, address(), time), Outcome::Dropped);
    }
    // Nor are any of those answered by a server that does not validate addresses, which also drops an Initial packet that does not open, or that it cannot start a session for.
    let (_, mut host, time) = Host::new(AddressValidation::Never);
    let mut altered = first.clone();
    *altered.last_mut().unwrap() ^= 1;
    for datagram in dropped.iter().chain([&altered]) {
        assert_eq!(host.receive(datagram, address(), time), Outcome::Dropped);
    }
    host.endpoint.tokens.provider().faults().start = true;
    assert_eq!(host.receive(&first, address(), time), Outcome::Dropped);
    assert_eq!(host.endpoint.connection_count(), 0);
}

#[test]
fn accepts_an_initial_packet_that_breaks_a_rule_to_close_it() {
    // A packet that opens, but whose first frame, HANDSHAKE_DONE, a client never sends: the connection closes with PROTOCOL_VIOLATION, and so is kept, to send the close.
    let (connector, mut host, time) = Host::new(AddressValidation::Never);
    let datagram = opening(&connector, &[0x1e]);
    assert_eq!(
        host.receive(&datagram, address(), time),
        Outcome::Accepted(Handle(0))
    );
    let server = host.connection(Handle(0));
    assert_eq!(server.state(), State::Closing);
    assert!(!flush(server, TIME).is_empty());
}

#[test]
fn drops_an_initial_packet_that_closes_the_connection() {
    // CONNECTION_CLOSE with no error, frame type 0 and no reason: the connection would drain, with nothing to send.
    let (connector, mut host, time) = Host::new(AddressValidation::Never);
    let datagram = opening(&connector, &[0x1c, 0, 0, 0]);
    assert_eq!(host.receive(&datagram, address(), time), Outcome::Dropped);
    assert_eq!(host.endpoint.connection_count(), 0);
}

/// A client's Initial packet to the original destination, without a token, whose frames are `frames` and then PADDING, sealed under its Initial keys.
fn opening(connector: &Faulty<Connector>, frames: &[u8]) -> Vec<u8> {
    let destination = id(ORIGINAL_DESTINATION);
    let mut datagram = crafted(LongPacketType::Initial, &destination, &[], DATAGRAM_SIZE);
    let layout_end = 1 + 4 + 1 + 8 + 1 + 4 + 1 + 2;
    datagram[layout_end + 1..layout_end + 1 + frames.len()].copy_from_slice(frames);
    let keys = connector
        .initial_keys(crate::tls::Version::V1, &destination)
        .unwrap();
    protection::seal(
        &keys.local,
        PacketNumber::new(0).unwrap(),
        layout_end,
        &mut datagram[..layout_end + 100],
    )
    .unwrap();
    datagram
}

/// Before the generator's first tick, the endpoint issues no identifier, so it accepts no connection, but still answers with a Retry, whose identifier is not the generator's, unless a load balancer could decode the client's.
#[test]
fn drops_what_it_cannot_issue_an_identifier_or_retry_for() {
    let (connector, mut host, time) = Host::new(AddressValidation::Never);
    let early = Timestamp {
        system: SYSTEM,
        ..time
    };
    let first = flush(&mut connect(&connector), TIME).remove(0);
    assert_eq!(host.receive(&first, address(), early), Outcome::Dropped);
    let (connector, mut host, time) = Host::new(AddressValidation::Always);
    let (_, second) = retried(&connector, &mut host, early);
    assert_eq!(host.receive(&second, address(), early), Outcome::Dropped);
    // Nor a Retry to an identifier a load balancer could decode, which needs one from the generator.
    let decodable = crafted(LongPacketType::Initial, &[1 << 5; 12], &[], DATAGRAM_SIZE);
    assert_eq!(host.receive(&decodable, address(), early), Outcome::Dropped);
    assert!(matches!(
        host.receive(&decodable, address(), time),
        Outcome::Answer(_)
    ));
    assert_eq!(
        host.receive(&second, address(), time),
        Outcome::Accepted(Handle(0))
    );
    let (connector, mut host, time) = Host::new(AddressValidation::Always);
    let first = flush(&mut connect(&connector), TIME).remove(0);
    host.endpoint.tokens.provider().faults().retry_tag = true;
    assert_eq!(host.receive(&first, address(), time), Outcome::Dropped);
}

/// A client that chose as its identifier the one the endpoint's next Retry would have, as it could only by chance or by knowing the key, gets a Retry from another.
#[test]
fn a_retry_never_has_the_clients_identifier() {
    let (_, mut host, time) = Host::new(AddressValidation::Always);
    let next = RetryIds::new(&mut Sequence(3)).next(&[]);
    let initial = crafted(LongPacketType::Initial, &next, &[], DATAGRAM_SIZE);
    let Outcome::Answer(retry) = host.receive(&initial, address(), time) else {
        panic!("a Retry");
    };
    let mut changed = next.to_vec();
    changed[RETRY_ID_SIZE - 1] ^= 1;
    assert_eq!(long_header(&retry).source(), &changed[..]);
}

/// Behind a QUIC-LB balancer, a client's identifier that decodes sends its first Initial packet by decoding, so the Retry's identifier must send its next ones to the same server, which alone accepts its token: an unroutable one would take the balancer's fallback, here to another server, which would close the connection with INVALID_TOKEN.
#[test]
fn a_retry_brings_a_balanced_client_back() {
    let codec = ConnectionIdCodec::new(RoutingConfiguration {
        codepoint: Codepoint::new(2).unwrap(),
        server_id_size: 1,
        nonce_size: 7,
        server_use_size: 0,
        self_described_size: false,
        protection: ServerIdProtection::Encrypted([0x42; 16]),
    })
    .unwrap();
    let mut codecs = ConnectionIdCodecs::new();
    codecs.insert(codec.clone());
    let generator = |server: u8, seed| {
        let server_id = ServerId::new(&[server]).unwrap();
        ConnectionIdGenerator::new(codec.clone(), server_id, SYSTEM, &mut Sequence(seed)).unwrap()
    };
    let (connector, mut first_server, time) =
        Host::with_generator(AddressValidation::Always, generator(1, 4), SYSTEM);
    let (_, mut second_server, _) =
        Host::with_generator(AddressValidation::Always, generator(2, 5), SYSTEM);
    // Servers do not share token keys.
    let (_, acceptor) = support::providers();
    second_server.endpoint.tokens =
        RetryTokens::new(Faulty::new(acceptor), &mut Sequence(9), LIFETIME).unwrap();
    // The balancer sends an identifier that decodes to the first server to it, and any other, by its addresses, to the second.
    let balance = |datagram: &[u8]| {
        let server_id = codecs.server_id(long_header(datagram).destination());
        usize::from(server_id.is_none_or(|server_id| server_id.as_bytes() != [1]))
    };
    let original = generator(1, 6)
        .issue(&[], SYSTEM, &mut Sequence(7))
        .unwrap();
    let mut client = connect_to(&connector, original);
    let first = flush(&mut client, TIME).remove(0);
    assert_eq!(balance(&first), 0);
    let Outcome::Answer(retry) = first_server.receive(&first, address(), time) else {
        panic!("a Retry");
    };
    deliver(&mut client, &connector, retry);
    let second = flush(&mut client, TIME).remove(0);
    assert_eq!(
        balance(&second),
        0,
        "the client's next Initial goes elsewhere"
    );
    assert_eq!(
        first_server.receive(&second, address(), time),
        Outcome::Accepted(Handle(0))
    );
    let Outcome::Answer(close) = second_server.receive(&second, address(), time) else {
        panic!("the other server's close");
    };
    let close = LongPacket::parse(long_header(&close)).unwrap();
    assert_eq!(close.packet_type(), LongPacketType::Initial);
    // Only an identifier of the configuration's codepoint that holds its plaintext could decode; others get an unroutable identifier.
    let mut retry_source = |destination: &[u8]| {
        let initial = crafted(LongPacketType::Initial, destination, &[], DATAGRAM_SIZE);
        let Outcome::Answer(retry) = first_server.receive(&initial, address(), time) else {
            panic!("a Retry");
        };
        long_header(&retry).source()[0] >> 5
    };
    assert_eq!(retry_source(&[2 << 5; 9]), 2);
    assert_eq!(retry_source(&[2 << 5; 8]), 0b111);
    assert_eq!(retry_source(&[3 << 5; 9]), 0b111);
}

/// Under clear text a load balancer reads the server identifier from the first octets, and may read a shorter one than this server's 8 bytes, so it could route any identifier of the configuration's codepoint, here an 8-byte one, and a Retry to one spends a nonce, as the generator shows.
#[test]
fn a_clear_text_identifier_decodes_by_its_first_octets() {
    let codec = ConnectionIdCodec::new(RoutingConfiguration {
        codepoint: Codepoint::new(2).unwrap(),
        server_id_size: 8,
        nonce_size: 7,
        server_use_size: 0,
        self_described_size: false,
        protection: ServerIdProtection::ClearText,
    })
    .unwrap();
    let generator = ConnectionIdGenerator::new(
        codec,
        ServerId::new(&[1; 8]).unwrap(),
        SYSTEM,
        &mut Sequence(4),
    )
    .unwrap();
    let (_, mut host, time) = Host::with_generator(AddressValidation::Always, generator, SYSTEM);
    let remaining = |host: &Host| match host.endpoint.generator().remaining(SYSTEM) {
        Remaining::Count(count) => count,
        other => panic!("a count, not {other:?}"),
    };
    let before = remaining(&host);
    let initial = crafted(LongPacketType::Initial, &[2 << 5; 8], &[], DATAGRAM_SIZE);
    let Outcome::Answer(retry) = host.receive(&initial, address(), time) else {
        panic!("a Retry");
    };
    assert_eq!(long_header(&retry).source()[0] >> 5, 2);
    assert_eq!(remaining(&host), before - 1);
}

#[test]
fn retries_a_token_from_elsewhere() {
    let (_, mut host, time) = Host::new(AddressValidation::Always);
    let initial = crafted(
        LongPacketType::Initial,
        &id(3),
        b"another server's",
        DATAGRAM_SIZE,
    );
    let Outcome::Answer(retry) = host.receive(&initial, address(), time) else {
        panic!("a Retry");
    };
    assert_eq!(
        LongPacket::parse(long_header(&retry))
            .unwrap()
            .packet_type(),
        LongPacketType::Retry
    );
}

#[test]
fn drops_an_initial_whose_new_identifier_is_taken() {
    // A client that chose as its identifier the one the endpoint issues next, as it could only by chance, or by predicting them.
    let (connector, mut host, time) = Host::new(AddressValidation::Never);
    let (mut twin, _) = generator(2);
    let mut random = Sequence(3);
    // The endpoint draws its Retry identifiers' key first.
    random.fill(&mut [0; 16]);
    twin.issue(&[], time.system, &mut random).unwrap();
    let next = twin.issue(&[], time.system, &mut random).unwrap();
    let mut client = connect_to(&connector, next);
    let first = flush(&mut client, TIME).remove(0);
    assert_eq!(
        host.receive(&first, address(), time),
        Outcome::Accepted(Handle(0))
    );
    let first = flush(&mut connect_to(&connector, id(5)), TIME).remove(0);
    assert_eq!(host.receive(&first, address(), time), Outcome::Dropped);
    assert_eq!(host.endpoint.connection_count(), 1);
}

#[test]
fn checks_its_configuration() {
    let (_, acceptor) = support::providers();
    let endpoint = |server_use: &[u8], parameters: TransportParameters| {
        Endpoint::new(
            RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap(),
            generator(2).0,
            Sequence(3),
            parameters,
            AddressValidation::Never,
            server_use,
        )
        .map(drop)
        .map_err(|error| error.kind())
    };
    assert_eq!(
        endpoint(&[1], TransportParameters::default()),
        Err(io::ErrorKind::InvalidInput)
    );
    let datagrams = TransportParameters {
        max_datagram_frame_size: Some(1200),
        ..TransportParameters::default()
    };
    assert_eq!(endpoint(&[], datagrams), Err(io::ErrorKind::InvalidInput));
    assert_eq!(endpoint(&[], TransportParameters::default()), Ok(()));
}
