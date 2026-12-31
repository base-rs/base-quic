// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times a server's endpoint deciding what each datagram is for, through [`base_quic::endpoint`], on the paths anyone can drive with datagrams from any address, and on the steady state's routing, against the same work done directly with `wire`, `retry`, `protection` and `connection`, so that the difference is what the endpoint adds: its checks, its routes and its handles. Callgrind's count of calls to `malloc` within [`time`] gives the allocations of each.
//!
//! The cases, each with a `direct-` baseline:
//!
//! - `flood`: a client's first Initial packet, without a token, answered with a Retry by an endpoint that validates addresses; directly, parsing it, encrypting a count for the Retry's identifier and writing the Retry. `flood-decodable` is the same to an identifier a load balancer could decode, as an attacker can choose, so that the Retry's identifier comes from the generator. `flood-system` is the same as `flood` with the operating system's random source, which the Retry token's nonce draws from, and has no baseline.
//! - `invalid-token`: an Initial packet with a Retry token returned from another address, answered with a close, with no limit on closes; directly, the token's check, the Initial keys, opening the packet and sealing the close. `invalid-token-limited` is the same past the limit, dropped, and has no baseline.
//! - `negotiate`: a long header of an unsupported version, answered with Version Negotiation.
//! - `small`: an Initial packet in a datagram too small to start a connection, dropped.
//! - `unknown`: a short header to an identifier routed nowhere, dropped.
//! - `route`: a short header routed to its connection; directly, parsing it and a map lookup.
//! - `accept`: a client's first Initial packet accepted by an endpoint that does not validate addresses, after which the connection is removed and discarded; directly, issuing an identifier, the connection's start and its first datagram.
//! - `accept-garbage`: the same with the packet's tag altered, so that it does not open. The baseline does what the endpoint does, starting the session before opening the packet; opening first would save the session for packets that do not open, but not for those an attacker seals, which anyone can.
//!
//! Run with `cargo bench -p base-quic --bench endpoint -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per datagram. The `accept` cases run a hundredth of the iterations. Cases run in one process disturb one another's caches and allocator, so for figures to compare, run each alone.

use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit},
};
use base_buffer::{OwnedBuffer, SlotPool};
use base_endpoint::tls::{Acceptor, Configuration, Connector, Identity, Verification};
use base_quic::connection::{Connection, DATAGRAM_SIZE};
use base_quic::endpoint::{AddressValidation, Endpoint, Received, Timestamp};
use base_quic::protection;
use base_quic::retry::{RetryTokens, TokenError};
use base_quic::tls::{QuicAccept, QuicConnection, Version as TlsVersion};
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::{
    Codepoint, ConnectionId, ConnectionIdCodec, ConnectionIdGenerator, Header, IssueError,
    LongPacket, PacketNumber, RandomSource, RoutingConfiguration, ServerId, SystemRandom, Version,
    VersionNegotiation,
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use std::{hint::black_box, time::Instant};

const TIME: Duration = Duration::from_secs(1_000);
const SYSTEM: Duration = ConnectionIdGenerator::EPOCH
    .checked_add(Duration::from_secs(100))
    .unwrap();
const LIFETIME: Duration = Duration::from_secs(10);

/// A fast deterministic random source, xorshift64, for measurement only: a server's must be unpredictable.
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

/// A generator of Base's default configuration, and the wall-clock time its first tick starts.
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
    let Err(IssueError::NotBefore(start)) = generator.issue(&[], SYSTEM, &mut Sequence(seed))
    else {
        panic!("a generator waits for its first tick");
    };
    (generator, start)
}

fn endpoint(
    acceptor: &Acceptor,
    validation: AddressValidation,
) -> (Endpoint<Acceptor, Sequence>, Timestamp) {
    endpoint_with(acceptor, validation, Sequence(3))
}

/// An endpoint whose random source is `random`.
fn endpoint_with<R: RandomSource>(
    acceptor: &Acceptor,
    validation: AddressValidation,
    random: R,
) -> (Endpoint<Acceptor, R>, Timestamp) {
    let tokens = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    let (generator, start) = generator(2);
    let endpoint = Endpoint::new(
        tokens,
        generator,
        random,
        TransportParameters::default(),
        validation,
        &[],
    )
    .unwrap();
    let time = Timestamp {
        monotonic: TIME,
        system: start,
    };
    (endpoint, time)
}

/// The first datagram of a client whose first destination identifier is `original_destination`, and the client.
fn first_datagram(
    connector: &Connector,
    original_destination: &[u8],
) -> (Vec<u8>, Connection<QuicConnection>) {
    let mut client = Connection::connect(
        connector,
        "localhost",
        Version::V1,
        &TransportParameters::default(),
        ConnectionId::new(&[0xc1; 8]).unwrap(),
        ConnectionId::new(original_destination).unwrap(),
        TIME,
    )
    .unwrap();
    let mut output = [0; DATAGRAM_SIZE];
    let size = client.send(&mut output, TIME).unwrap();
    (output[..size].to_vec(), client)
}

fn long_header(bytes: &[u8]) -> base_quic::wire::LongHeader<'_> {
    let Ok(Header::Long(header)) = Header::parse(bytes, |_| None) else {
        panic!("a long header");
    };
    header
}

/// Whether `destination` routes nowhere, as an endpoint checks of every datagram first.
#[inline]
fn unrouted(routes: &HashMap<ConnectionId, u32>, destination: &[u8]) -> bool {
    !routes.contains_key(destination)
}

/// The nanoseconds each call of `operation` takes, over `iterations` calls; never inlined, so that a profiler can collect within it alone.
#[inline(never)]
fn time(iterations: u64, mut operation: impl FnMut(u64)) -> f64 {
    let start = Instant::now();
    for iteration in 0..iterations {
        operation(black_box(iteration));
    }
    start.elapsed().as_nanos() as f64 / iterations as f64
}

/// `datagram` received into a slot of `pool`, as a connection takes it: the accepting cases copy theirs into a buffer the same way.
fn received(pool: &SlotPool, datagram: &[u8]) -> OwnedBuffer {
    let mut buffer = pool.try_acquire().expect("the case returned its slot");
    buffer.truncate(datagram.len());
    buffer.data_mut().copy_from_slice(datagram);
    buffer
}

fn main() {
    // `cargo bench` passes `--bench`; `cargo test --all-targets` runs this too, briefly, without it.
    let benchmarking = std::env::args().any(|argument| argument == "--bench");
    let arguments: Vec<String> = std::env::args()
        .skip(1)
        .filter(|argument| argument != "--bench")
        .collect();
    let iterations = arguments
        .get(1)
        .map_or(if benchmarking { 1_000_000 } else { 100 }, |count| {
            count.parse().unwrap()
        });

    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let (certificate, key) = (generated.cert.pem(), generated.signing_key.serialize_pem());
    let identity = Identity::parse_pem(certificate.as_bytes(), key.as_bytes()).unwrap();
    let acceptor = Acceptor::new(&Configuration::new().with_identity(identity)).unwrap();
    let connector =
        Connector::new(&Configuration::new().with_verification(Verification::None)).unwrap();
    let address = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));
    let elsewhere = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 4433));
    let mut output = [0; DATAGRAM_SIZE];

    let (first, mut client) = first_datagram(
        &connector,
        &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );

    // Validating: the flood of Initial packets without a token, and a token returned from elsewhere, to an endpoint with a connection, so that its routes are not empty, which a map would answer without hashing.
    let (mut validating, time_now) = endpoint(&acceptor, AddressValidation::Always);
    let (other_first, mut other) = first_datagram(&connector, &[0x2a; 8]);
    let Received::Answer(range) =
        validating.receive(&mut other_first.clone(), address, time_now, &mut output)
    else {
        panic!("a Retry");
    };
    assert!(other.receive_retry(&connector, &output[range]).unwrap());
    let size = other.send(&mut output, TIME).unwrap();
    let Received::Accepted(_, _validated) =
        validating.receive(&mut output[..size].to_vec(), address, time_now, &mut output)
    else {
        panic!("an accepted connection");
    };
    let Received::Answer(range) =
        validating.receive(&mut first.clone(), address, time_now, &mut output)
    else {
        panic!("a Retry");
    };
    assert!(client.receive_retry(&connector, &output[range]).unwrap());
    let size = client.send(&mut output, TIME).unwrap();
    let with_token = output[..size].to_vec();
    let mut buffer = with_token.clone();
    assert!(matches!(
        validating.receive(&mut buffer, elsewhere, time_now, &mut output),
        Received::Answer(_)
    ));

    // The parts of those directly: a generator and token keys of their own, the Initial keys, and the close an endpoint sends, written once.
    let (mut direct_generator, _) = generator(2);
    let mut direct_tokens = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    let mut direct_random = Sequence(3);
    let retry_ids = Aes128::new(&[9; 16].into());
    let mut retry_count = 0_u64;
    let mut close = [0; DATAGRAM_SIZE];
    let close_size = {
        let Received::Answer(range) =
            validating.receive(&mut with_token.clone(), elsewhere, time_now, &mut close)
        else {
            panic!("a close");
        };
        range.len()
    };
    let close_packet_number_offset = LongPacket::parse(long_header(&close[..close_size]))
        .unwrap()
        .packet_number_offset();
    let token_header = long_header(&with_token);
    let token_packet = LongPacket::parse(token_header).unwrap();
    let token_destination = token_header.destination().to_vec();
    let token_offset = token_packet.packet_number_offset();
    let token_size = token_packet.packet().len();

    let mut negotiate = first.clone();
    negotiate[1..5].copy_from_slice(&0x1a2a_3a4a_u32.to_be_bytes());
    let small = first[..DATAGRAM_SIZE - 1].to_vec();

    // Not validating: accepting, and the routes of an accepted connection.
    let (mut accepting, accept_time) = endpoint(&acceptor, AddressValidation::Never);
    let (mut routing, route_time) = endpoint(&acceptor, AddressValidation::Never);
    let Received::Accepted(_, routed) =
        routing.receive(&mut first.clone(), address, route_time, &mut output)
    else {
        panic!("an accepted connection");
    };
    // Short headers to the size of the identifiers the endpoint issues.
    let id_size = routed.local_id().len();
    let mut route = vec![0x40; DATAGRAM_SIZE];
    route[1..1 + id_size].copy_from_slice(routed.local_id());
    let mut unknown = vec![0x40; DATAGRAM_SIZE];
    unknown[1..1 + id_size].fill(0x55);
    let mut routes = HashMap::new();
    routes.insert(*routed.local_id(), 0_u32);
    let mut garbage = first.clone();
    *garbage.last_mut().unwrap() ^= 1;
    let parameters = TransportParameters::default();

    let mut flood = first.clone();
    // A client's identifier of the configuration's codepoint, 1, as long as its identifiers, which a load balancer could decode.
    let (mut decodable, _) = first_datagram(&connector, &[1 << 5 | 0x0b; 12]);
    let (mut system, system_time) =
        endpoint_with(&acceptor, AddressValidation::Always, SystemRandom);
    let mut small = small;
    // Accepting starts a TLS session, about a hundred times the work of the other cases, so it runs a hundredth as often.
    let heavy = (iterations / 100).max(1);
    let pool = SlotPool::new(2, 2048).unwrap();
    let names = [
        "flood",
        "direct-flood",
        "flood-system",
        "flood-decodable",
        "invalid-token",
        "direct-invalid-token",
        "invalid-token-limited",
        "negotiate",
        "direct-negotiate",
        "small",
        "direct-small",
        "unknown",
        "direct-unknown",
        "route",
        "direct-route",
        "accept",
        "direct-accept",
        "accept-garbage",
        "direct-accept-garbage",
    ];
    for name in names {
        if arguments.first().is_some_and(|case| case != name) {
            continue;
        }
        let nanoseconds = match name {
            "flood" => time(iterations, |_| {
                let received = validating.receive(&mut flood, address, time_now, &mut output);
                assert!(matches!(received, Received::Answer(_)));
            }),
            "direct-flood" => time(iterations, |_| {
                let Ok(Header::Long(header)) = Header::parse(black_box(&first), |_| None) else {
                    panic!("a long header");
                };
                assert!(unrouted(&routes, header.destination()));
                let packet = LongPacket::parse(header).unwrap();
                assert!(packet.token().is_empty());
                retry_count += 1;
                let mut block = Array::from(u128::from(retry_count).to_be_bytes());
                retry_ids.encrypt_block(&mut block);
                let mut bytes = [0b111 << 5 | 11; 12];
                bytes[1..].copy_from_slice(&block[..11]);
                bytes[11] ^= u8::from(bytes[..] == *header.destination());
                let source = ConnectionId::new(&bytes).unwrap();
                let retry = direct_tokens
                    .retry(
                        &mut direct_random,
                        packet.header(),
                        &source,
                        address,
                        TIME,
                        &mut output,
                    )
                    .unwrap();
                black_box(retry);
            }),
            "flood-decodable" => time(iterations, |_| {
                let received = validating.receive(&mut decodable, address, time_now, &mut output);
                assert!(matches!(received, Received::Answer(_)));
            }),
            "flood-system" => time(iterations, |_| {
                let received = system.receive(&mut flood, address, system_time, &mut output);
                assert!(matches!(received, Received::Answer(_)));
            }),
            "invalid-token" => {
                validating.set_invalid_token_close_limit(u32::MAX);
                time(iterations, |_| {
                    buffer.copy_from_slice(&with_token);
                    let received =
                        validating.receive(&mut buffer, elsewhere, time_now, &mut output);
                    assert!(matches!(received, Received::Answer(_)));
                })
            }
            "invalid-token-limited" => {
                validating.set_invalid_token_close_limit(0);
                time(iterations, |_| {
                    buffer.copy_from_slice(&with_token);
                    let received =
                        validating.receive(&mut buffer, elsewhere, time_now, &mut output);
                    assert!(matches!(received, Received::Dropped));
                })
            }
            "direct-invalid-token" => time(iterations, |_| {
                buffer.copy_from_slice(&with_token);
                let Ok(Header::Long(header)) = Header::parse(black_box(&buffer), |_| None) else {
                    panic!("a long header");
                };
                assert!(unrouted(&routes, header.destination()));
                let packet = LongPacket::parse(header).unwrap();
                assert_eq!(
                    direct_tokens.validate(packet.token(), &header, elsewhere, TIME),
                    Err(TokenError::Invalid)
                );
                let keys = acceptor
                    .initial_keys(TlsVersion::V1, &token_destination)
                    .unwrap();
                let packet = &mut buffer[..token_size];
                let unprotected = protection::remove_header_protection(
                    &keys.remote.header,
                    None,
                    token_offset,
                    packet,
                )
                .unwrap();
                black_box(protection::open(&keys.remote.packet, unprotected, packet).unwrap());
                output[..close_size].copy_from_slice(&close[..close_size]);
                protection::seal(
                    &keys.local,
                    PacketNumber::new(0).unwrap(),
                    close_packet_number_offset,
                    &mut output[..close_size],
                )
                .unwrap();
                black_box(&output);
            }),
            "negotiate" => time(iterations, |_| {
                let received = validating.receive(&mut negotiate, address, time_now, &mut output);
                assert!(matches!(received, Received::Answer(_)));
            }),
            "direct-negotiate" => time(iterations, |_| {
                let Ok(Header::Long(header)) = Header::parse(black_box(&negotiate), |_| None)
                else {
                    panic!("a long header");
                };
                assert!(unrouted(&routes, header.destination()));
                let mut unused = [0];
                direct_random.fill(&mut unused);
                let size = VersionNegotiation::encode_answer(
                    &mut output,
                    &header,
                    &[Version::V1, Version::V2],
                    unused[0],
                );
                black_box(size.unwrap());
            }),
            "small" => time(iterations, |_| {
                let received = validating.receive(&mut small, address, time_now, &mut output);
                assert!(matches!(received, Received::Dropped));
            }),
            "direct-small" => time(iterations, |_| {
                let Ok(Header::Long(header)) = Header::parse(black_box(&small), |_| None) else {
                    panic!("a long header");
                };
                assert!(unrouted(&routes, header.destination()));
            }),
            "unknown" => time(iterations, |_| {
                let received = validating.receive(&mut unknown, address, time_now, &mut output);
                assert!(matches!(received, Received::Dropped));
            }),
            "direct-unknown" => time(iterations, |_| {
                let Ok(Header::Short(header)) =
                    Header::parse(black_box(&unknown), |_| Some(id_size))
                else {
                    panic!("a short header");
                };
                assert!(unrouted(&routes, header.destination()));
            }),
            "route" => time(iterations, |_| {
                let received = routing.receive(&mut route, address, route_time, &mut output);
                assert!(matches!(received, Received::Connection(_)));
            }),
            "direct-route" => time(iterations, |_| {
                let Ok(Header::Short(header)) = Header::parse(black_box(&route), |_| Some(id_size))
                else {
                    panic!("a short header");
                };
                black_box(routes.get(header.destination()).unwrap());
            }),
            "accept" => time(heavy, |_| {
                buffer.copy_from_slice(&first);
                let Received::Accepted(handle, connection) =
                    accepting.receive(&mut buffer, address, accept_time, &mut output)
                else {
                    panic!("an accepted connection");
                };
                accepting.remove(handle);
                drop(black_box(connection));
            }),
            "direct-accept" => time(heavy, |_| {
                let local_id = direct_generator
                    .issue(&[], time_now.system, &mut direct_random)
                    .unwrap();
                let mut connection = Box::new(
                    Connection::accept(
                        &acceptor,
                        &long_header(&first),
                        &parameters,
                        local_id,
                        None,
                        TIME,
                    )
                    .unwrap(),
                );
                connection.receive(received(&pool, &first), TIME);
                drop(black_box(connection));
            }),
            "accept-garbage" => time(heavy, |_| {
                buffer.copy_from_slice(&garbage);
                let received = accepting.receive(&mut buffer, address, accept_time, &mut output);
                assert!(matches!(received, Received::Dropped));
            }),
            _ => time(heavy, |_| {
                let local_id = direct_generator
                    .issue(&[], time_now.system, &mut direct_random)
                    .unwrap();
                let mut connection = Box::new(
                    Connection::accept(
                        &acceptor,
                        &long_header(&garbage),
                        &parameters,
                        local_id,
                        None,
                        TIME,
                    )
                    .unwrap(),
                );
                connection.receive(received(&pool, &garbage), TIME);
                drop(black_box(connection));
            }),
        };
        println!("{name}: {nanoseconds:.2} ns");
    }
}
