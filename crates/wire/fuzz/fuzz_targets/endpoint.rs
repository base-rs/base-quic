// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A server's endpoint, validating addresses or not as the first byte says, takes what the fuzzer sends it from three addresses as time passes: raw datagrams, short headers to identifiers it routes, and Initial packets of any version that the harness seals with the toy provider's keys, to identifiers it routes, to a Retry's, or to new ones, with no token, a token from one of its Retries, that token altered, or the fuzzer's bytes, and perhaps a tag that fails or a Length that does not parse; and the fuzzer removes connections, again or not. A model of its routes checks every outcome: a datagram whose destination identifier the model routes goes to that connection; any other is dropped, accepted as a new connection, or answered. An answer is never larger than the datagram, is sent only for datagrams of at least 1200 bytes, and is Version Negotiation listing both versions for an unsupported version, a Retry that verifies, for a server that validates addresses, or a close with INVALID_TOKEN that opens under the client's Initial keys, for a packet with a token. Every datagram the harness builds has one outcome it expects, which it requires:
//!
//! - an unrouted short header is dropped, and a long header of an unsupported version is answered with Version Negotiation in a datagram of at least 1200 bytes, and otherwise dropped;
//! - a packet of version 1 or 2 is dropped unless it is a parseable Initial packet in a datagram of at least 1200 bytes, to an identifier of at least 8 bytes, whatever its token;
//! - one whose token is marked as a Retry token, but is not one of the endpoint's, unaltered, from the address and of the version it was issued for, to its Retry's identifier, within its lifetime, is answered with a close if it opens, and otherwise dropped;
//! - one with such a valid token is accepted, with an identifier from the generator, once it issues them, if it opens and leaves the connection more to do than drain;
//! - one with no token, or one not marked, is answered by a server that validates addresses with a Retry, from an identifier that is not the client's and no other Retry's: one from the generator, once it issues them, if the client's has the configuration's codepoint and is long enough to decode, and otherwise an unroutable one of 12 bytes; it is otherwise accepted as above, and dropped otherwise;
//! - past the limit a second on closes, one that would be answered with a close, or found not to open, is dropped.

#![no_main]

#[path = "common/provider.rs"]
mod provider;
#[path = "common/session.rs"]
#[expect(
    dead_code,
    reason = "the toy session's key helpers serve the crypto targets"
)]
mod session;

use base_quic::TransportErrorCode;
use base_quic::connection::{Connection, DATAGRAM_SIZE, State};
use base_quic::endpoint::{
    AddressValidation, Endpoint, Handle, INVALID_TOKEN_CLOSE_LIMIT, Received, Timestamp, VERSIONS,
};
use base_quic::frame::Frame;
use base_quic::protection::{self, tls_version};
use base_quic::retry::{RetryTokens, verify};
use base_quic::tls::QuicConnect;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::{
    Codepoint, ConnectionId, ConnectionIdCodec, ConnectionIdGenerator, Header, IssueError,
    LongHeader, LongHeaderFields, LongPacket, LongPacketType, PacketNumber, RandomSource,
    RoutingConfiguration, ServerId, Version, VersionNegotiation,
};
use libfuzzer_sys::fuzz_target;
use provider::Provider;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const LIFETIME: Duration = Duration::from_secs(10);
const TIME: Duration = Duration::from_secs(1_000);
const SYSTEM: Duration = ConnectionIdGenerator::EPOCH
    .checked_add(Duration::from_secs(100))
    .unwrap();
/// The size of the identifiers the endpoint issues, under Base's default configuration.
const IDENTIFIER_SIZE: usize = 12;
/// The size of their plaintext, the server identifier and nonce, which a load balancer decodes; the configuration has no server-use bytes.
const PLAINTEXT_SIZE: usize = 11;

/// Reads the fuzzer's input a field at a time; an input that runs out ends the run.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn bytes(&mut self, size: usize) -> Option<Vec<u8>> {
        let (bytes, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(bytes.to_vec())
    }
}

/// Secrets that never repeat, as from an unpredictable source: a hash of the whole input and a count.
struct Secrets(u64, u64);

impl RandomSource for Secrets {
    fn fill(&mut self, output: &mut [u8]) {
        self.1 += 1;
        for (chunk, index) in output.chunks_mut(8).zip(0_u64..) {
            let mut hasher = DefaultHasher::new();
            (self.0, self.1, index).hash(&mut hasher);
            chunk.copy_from_slice(&hasher.finish().to_le_bytes()[..chunk.len()]);
        }
    }
}

/// A token from one of the endpoint's Retries, and what it was issued for.
struct Issued {
    token: Vec<u8>,
    original_destination: Vec<u8>,
    retry_source: Vec<u8>,
    version: Version,
    address: usize,
    time: Duration,
}

/// What the harness expects of a datagram, unless the model routes it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Expected {
    /// The fuzzer's bytes, which may be anything but routed.
    Any,
    Dropped,
    Accepted,
    Retry,
    Close,
    Negotiation,
}

/// The first byte of a Retry token, less its key generation bit, and the sizes of the tokens an endpoint issues: those it validates, rather than not recognise.
const RETRY_FORMAT: u8 = 0x52;
const TOKEN_SIZES: std::ops::RangeInclusive<usize> = 33..=53;

/// Whether a load balancer could route `destination` by decoding it under the endpoint's configuration, codepoint 1, so that a Retry to it takes an identifier from the generator.
fn decodes(destination: &[u8]) -> bool {
    destination.first().is_some_and(|first| first >> 5 == 1) && destination.len() > PLAINTEXT_SIZE
}

/// Whether the endpoint takes `token` for one of its Retry tokens, whether or not it is valid.
fn is_marked(token: &[u8]) -> bool {
    token
        .first()
        .is_some_and(|format| format & !1 == RETRY_FORMAT)
        && TOKEN_SIZES.contains(&token.len())
}

struct Harness {
    endpoint: Endpoint<Provider, Secrets>,
    validation: AddressValidation,
    addresses: [SocketAddr; 3],
    time: Timestamp,
    /// When the generator's first tick starts, before which it issues no identifier.
    start: Duration,
    /// The model: where each identifier routes, and the handles in use.
    routes: HashMap<Vec<u8>, Handle>,
    handles: Vec<Handle>,
    removed: Vec<Handle>,
    issued: Vec<Issued>,
    /// Identifiers to aim packets at: those routed, and Retries' sources.
    known: Vec<Vec<u8>>,
    /// The closes for refused tokens the endpoint sends a second, those sent in the current second, and its start.
    close_limit: u32,
    closes: u32,
    closes_start: Duration,
}

impl Harness {
    /// Whether the endpoint refuses the token of a client's Initial packet in `datagram` from `address`, to an identifier of at least 8 bytes, as one marked as a Retry token that is not valid; it drops a shorter identifier before reading its token.
    fn refuses(&self, datagram: &[u8], address: usize) -> bool {
        let Ok(Header::Long(header)) = Header::parse(datagram, |_| None) else {
            return false;
        };
        if datagram.len() < DATAGRAM_SIZE || tls_version(header.version()).is_none() {
            return false;
        }
        let Ok(packet) = LongPacket::parse(header) else {
            return false;
        };
        let token = packet.token();
        packet.packet_type() == LongPacketType::Initial
            && header.destination().len() >= 8
            && is_marked(token)
            && !self.issued.iter().any(|issued| {
                issued.token == token
                    && issued.address == address
                    && issued.version == header.version()
                    && issued.retry_source == header.destination()
                    && self.time.monotonic - issued.time < LIFETIME
            })
    }

    /// Takes a close from the second's, as the endpoint does.
    fn take_close(&mut self) -> bool {
        if self.time.monotonic.abs_diff(self.closes_start) >= Duration::from_secs(1) {
            self.closes_start = self.time.monotonic;
            self.closes = 0;
        }
        if self.closes == self.close_limit {
            return false;
        }
        self.closes += 1;
        true
    }

    fn receive(&mut self, datagram: &[u8], address: usize, expected: Expected) {
        let header = Header::parse(datagram, |_| Some(IDENTIFIER_SIZE)).ok();
        let routed = header.and_then(|header| {
            let destination = match header {
                Header::Short(short) => short.destination(),
                Header::Long(long) => long.destination(),
            };
            self.routes.get(destination).copied()
        });
        // Past the limit, a packet that would be answered with a close, or found not to open, is dropped before either.
        let expected = if routed.is_none() && self.refuses(datagram, address) && !self.take_close()
        {
            Expected::Dropped
        } else {
            expected
        };
        let mut buffer = datagram.to_vec();
        let mut output = [0; DATAGRAM_SIZE];
        let outcome =
            self.endpoint
                .receive(&mut buffer, self.addresses[address], self.time, &mut output);
        if let Some(handle) = routed {
            assert!(
                matches!(outcome, Received::Connection(routed) if routed == handle),
                "a routed datagram goes to its connection"
            );
            return;
        }
        let kind = match &outcome {
            Received::Connection(_) => panic!("a datagram for no connection routed to one"),
            Received::Dropped => Expected::Dropped,
            Received::Accepted(..) => Expected::Accepted,
            Received::Answer(range) => match Header::parse(&output[range.clone()], |_| None) {
                Ok(Header::Long(answer)) if answer.version() == Version::NEGOTIATION => {
                    Expected::Negotiation
                }
                Ok(Header::Long(answer))
                    if LongPacket::parse(answer)
                        .is_ok_and(|packet| packet.packet_type() == LongPacketType::Retry) =>
                {
                    Expected::Retry
                }
                _ => Expected::Close,
            },
        };
        assert!(
            expected == Expected::Any || kind == expected,
            "expected {expected:?}, not {kind:?}"
        );
        match outcome {
            Received::Connection(_) | Received::Dropped => {}
            Received::Accepted(handle, connection) => {
                let Some(Header::Long(header)) = header else {
                    panic!("accepted a datagram without a long header");
                };
                let packet =
                    LongPacket::parse(header).expect("accepted a long packet that does not parse");
                assert_eq!(packet.packet_type(), LongPacketType::Initial);
                assert!(datagram.len() >= DATAGRAM_SIZE);
                assert!(!self.handles.contains(&handle), "a handle given twice");
                let local_id = connection.local_id().to_vec();
                let time = self.time.monotonic;
                let validated = self.issued.iter().any(|issued| {
                    issued.token == packet.token()
                        && issued.retry_source == header.destination()
                        && issued.address == address
                        && issued.version == header.version()
                        && time - issued.time < LIFETIME
                });
                // An identifier the client chose must be at least 8 bytes, and so are the endpoint's.
                assert!(
                    header.destination().len() >= 8,
                    "accepted an identifier of under 8 bytes"
                );
                if self.validation == AddressValidation::Always {
                    assert!(
                        validated,
                        "accepted without a valid token from a Retry to its identifier"
                    );
                    assert_ne!(local_id, header.destination());
                }
                assert!(
                    !self.routes.contains_key(&local_id),
                    "an identifier routed twice"
                );
                self.routes.insert(local_id.clone(), handle);
                self.routes.insert(header.destination().to_vec(), handle);
                self.known.push(local_id);
                self.handles.push(handle);
            }
            Received::Answer(range) => {
                assert!(datagram.len() >= DATAGRAM_SIZE, "answered a small datagram");
                assert!(range.len() <= datagram.len(), "an answer that amplifies");
                let Some(Header::Long(received)) = header else {
                    panic!("answered a datagram without a long header");
                };
                let answer = &output[range];
                self.check_answer(&received, answer, address);
            }
        }
        assert_eq!(self.endpoint.connection_count(), self.handles.len());
    }

    /// Checks an answer to `received`.
    fn check_answer(&mut self, received: &LongHeader<'_>, answer: &[u8], address: usize) {
        let Ok(Header::Long(header)) = Header::parse(answer, |_| None) else {
            panic!("an answer that does not parse");
        };
        assert_eq!(header.destination(), received.source());
        if header.version() == Version::NEGOTIATION {
            assert!(
                tls_version(received.version()).is_none()
                    && received.version() != Version::NEGOTIATION
            );
            let negotiation = VersionNegotiation::parse(header).unwrap();
            assert_eq!(negotiation.source(), received.destination());
            assert!(negotiation.versions().eq(VERSIONS));
            return;
        }
        assert_eq!(header.version(), received.version());
        let packet = LongPacket::parse(header).expect("an answer that does not parse");
        let received_token = LongPacket::parse(*received).unwrap().token();
        match packet.packet_type() {
            LongPacketType::Retry => {
                assert_eq!(self.validation, AddressValidation::Always);
                assert!(
                    verify(&Provider, header.version(), received.destination(), &packet).unwrap()
                );
                let source = header.source();
                if decodes(received.destination()) {
                    assert!(source.len() == IDENTIFIER_SIZE && source[0] >> 5 == 1);
                } else {
                    assert!(source.len() == 12 && source[0] == 0b111 << 5 | 11);
                }
                assert_ne!(source, received.destination());
                assert!(
                    self.issued
                        .iter()
                        .all(|issued| issued.retry_source != source),
                    "a Retry's identifier given twice"
                );
                self.issued.push(Issued {
                    token: packet.token().to_vec(),
                    original_destination: received.destination().to_vec(),
                    retry_source: header.source().to_vec(),
                    version: header.version(),
                    address,
                    time: self.time.monotonic,
                });
                self.known.push(header.source().to_vec());
            }
            LongPacketType::Initial => {
                assert!(
                    is_marked(received_token),
                    "closed a connection without a marked token"
                );
                assert_eq!(header.source(), received.destination());
                let tls = tls_version(header.version()).unwrap();
                let keys =
                    QuicConnect::initial_keys(&Provider, tls, received.destination()).unwrap();
                let mut packet_bytes = packet.packet().to_vec();
                let unprotected = protection::remove_header_protection(
                    &keys.remote.header,
                    None,
                    packet.packet_number_offset(),
                    &mut packet_bytes,
                )
                .unwrap();
                let plaintext =
                    protection::open(&keys.remote.packet, unprotected, &mut packet_bytes)
                        .expect("a close that does not open");
                let Ok((Frame::ConnectionClose(close), _)) = Frame::parse(plaintext) else {
                    panic!("an Initial answer without CONNECTION_CLOSE");
                };
                assert_eq!(close.error_code, TransportErrorCode::INVALID_TOKEN.0);
            }
            other => panic!("an answer of type {other:?}"),
        }
    }

    /// An identifier from the input: one known, or new bytes of a size the input gives.
    fn identifier(&self, input: &mut Input<'_>) -> Option<Vec<u8>> {
        let choice = input.byte()?;
        if choice < 0x80 && !self.known.is_empty() {
            return Some(self.known[usize::from(choice) % self.known.len()].clone());
        }
        input.bytes(usize::from(choice) % 21)
    }

    /// An Initial or Handshake packet the input describes, sealed with the toy client's keys when of version 1 or 2, sent from an address it chooses.
    fn long(&mut self, input: &mut Input<'_>) -> Option<()> {
        let version = match input.byte()? % 4 {
            0 => Version::V1,
            1 => Version::V2,
            2 => Version::reserved(0x0a0a_0a0a),
            _ => Version(0x0000_0bad),
        };
        let destination = self.identifier(input)?;
        let source_size = usize::from(input.byte()? % 21);
        let source = input.bytes(source_size)?;
        let address = usize::from(input.byte()? % 3);
        // The original destination identifier of a token the endpoint should accept.
        let mut valid = None;
        let token = match input.byte()? % 4 {
            0 => Vec::new(),
            1 | 2 if !self.issued.is_empty() => {
                let index = usize::from(input.byte()?) % self.issued.len();
                let issued = &self.issued[index];
                let mut token = issued.token.clone();
                let flip = input.byte()?;
                if flip & 1 == 1 {
                    let at = usize::from(flip >> 1) % token.len();
                    token[at] ^= 1 << (flip % 8);
                } else if issued.address == address
                    && issued.version == version
                    && issued.retry_source == destination
                    && self.time.monotonic - issued.time < LIFETIME
                {
                    valid = Some(issued.original_destination.clone());
                }
                token
            }
            _ => {
                let size = usize::from(input.byte()? % 60);
                input.bytes(size)?
            }
        };
        let flags = input.byte()?;
        let packet_type = if flags & 1 == 1 {
            LongPacketType::Handshake
        } else {
            LongPacketType::Initial
        };
        let size = if flags & 2 == 2 {
            DATAGRAM_SIZE
        } else {
            usize::from(input.byte()?) * 5
        };
        let payload_size = usize::from(input.byte()?);
        let payload = input.bytes(payload_size)?;
        let Some(tls) = tls_version(version) else {
            let mut datagram = vec![0xc0 | flags & 0x3f];
            datagram.extend(version.0.to_be_bytes());
            datagram.push(destination.len() as u8);
            datagram.extend(&destination);
            datagram.push(source.len() as u8);
            datagram.extend(&source);
            datagram.extend(&payload);
            datagram.resize(datagram.len().max(size), 0);
            let expected = if datagram.len() >= DATAGRAM_SIZE {
                Expected::Negotiation
            } else {
                Expected::Dropped
            };
            self.receive(&datagram, address, expected);
            return Some(());
        };
        let mut datagram = vec![0; DATAGRAM_SIZE.max(size)];
        let layout = LongHeaderFields {
            version,
            packet_type,
            destination: &destination,
            source: &source,
            token: if packet_type == LongPacketType::Initial {
                &token
            } else {
                &[]
            },
            packet_number_size: 4,
            fixed_bit: true,
        }
        .encode(&mut datagram)?;
        let packet_number_offset = layout.packet_number_offset();
        let start = packet_number_offset + 4;
        let end = (start + payload.len() + 16)
            .max(start + 16)
            .min(size.max(start + 20));
        let payload_end = end - 16;
        let copied = payload_end.saturating_sub(start).min(payload.len());
        datagram[start..start + copied].copy_from_slice(&payload[..copied]);
        layout.set_length(&mut datagram, end - packet_number_offset)?;
        let keys = QuicConnect::initial_keys(&Provider, tls, &destination).ok()?;
        protection::seal(
            &keys.local,
            PacketNumber::new(0)?,
            packet_number_offset,
            &mut datagram[..end],
        )
        .ok()?;
        datagram.truncate(size.max(end));
        // The input may break the packet: its tag, so that it does not open, or its Length, so that it does not parse.
        let opens = match (flags & 4 == 4, flags & 8 == 8) {
            (true, _) => {
                datagram[end - 1] ^= 1;
                false
            }
            (false, true) => {
                layout.set_length(&mut datagram, 0x3fff)?;
                false
            }
            (false, false) => true,
        };
        let header = match Header::parse(&datagram, |_| None) {
            Ok(Header::Long(header)) => header,
            _ => unreachable!("the harness writes a long header"),
        };
        let parses = LongPacket::parse(header).is_ok();
        let issues = self.time.system >= self.start;
        let expected = if packet_type != LongPacketType::Initial
            || datagram.len() < DATAGRAM_SIZE
            || !parses
            || destination.len() < 8
        {
            Expected::Dropped
        } else if let Some(original_destination) = valid {
            if issues {
                self.acceptance(&datagram, opens, Some(&original_destination))
            } else {
                Expected::Dropped
            }
        } else if is_marked(&token) {
            if opens {
                Expected::Close
            } else {
                Expected::Dropped
            }
        } else if self.validation == AddressValidation::Always {
            if decodes(&destination) && !issues {
                Expected::Dropped
            } else {
                Expected::Retry
            }
        } else if !issues {
            Expected::Dropped
        } else {
            self.acceptance(&datagram, opens, None)
        };
        self.receive(&datagram, address, expected);
        Some(())
    }

    /// What becomes of an Initial packet that the endpoint accepts a connection from, validated for `original_destination` if any: accepted if it opens, unless the connection then only drains, as after a client's CONNECTION_CLOSE, which a connection started directly shows.
    fn acceptance(
        &self,
        datagram: &[u8],
        opens: bool,
        original_destination: Option<&[u8]>,
    ) -> Expected {
        if !opens {
            return Expected::Dropped;
        }
        let Ok(Header::Long(header)) = Header::parse(datagram, |_| None) else {
            unreachable!("the harness writes a long header");
        };
        let mut connection = Connection::accept(
            &Provider,
            &header,
            &TransportParameters::default(),
            ConnectionId::new(&[0x2a; IDENTIFIER_SIZE]).unwrap(),
            original_destination.map(|bytes| ConnectionId::new(bytes).unwrap()),
            self.time.monotonic,
        )
        .expect("the harness's parameters and identifiers are accepted");
        connection.receive(
            base_buffer::OwnedBuffer::from(datagram.to_vec()),
            self.time.monotonic,
        );
        match connection.state() {
            State::Draining | State::Closed => Expected::Dropped,
            _ => Expected::Accepted,
        }
    }

    /// A short header to an identifier the input chooses, with the input's bytes after it.
    fn short(&mut self, input: &mut Input<'_>) -> Option<()> {
        let destination = self.identifier(input)?;
        let address = usize::from(input.byte()? % 3);
        let size = usize::from(input.byte()?);
        let mut datagram = vec![0x40];
        datagram.extend(&destination);
        datagram.extend(input.bytes(size)?);
        self.receive(&datagram, address, Expected::Dropped);
        Some(())
    }
}

fuzz_target!(|data: &[u8]| {
    let mut hasher = DefaultHasher::new();
    data.hash(&mut hasher);
    let mut random = Secrets(hasher.finish(), 0);
    let mut input = Input(data);
    let Some(first) = input.byte() else {
        return;
    };
    let validation = if first & 1 == 1 {
        AddressValidation::Always
    } else {
        AddressValidation::Never
    };
    let tokens = RetryTokens::new(Provider, &mut random, LIFETIME).unwrap();
    let codec = ConnectionIdCodec::new(RoutingConfiguration::encrypted(
        Codepoint::new(1).unwrap(),
        [7; 16],
    ))
    .unwrap();
    let mut generator = ConnectionIdGenerator::new(
        codec,
        ServerId::new(&[0, 0, 1]).unwrap(),
        SYSTEM,
        &mut random,
    )
    .unwrap();
    // The first tick starts within a second of the generator; the harness's clock starts there, and, if the input asks, a moment before it, when the endpoint can issue no identifier.
    let Err(IssueError::NotBefore(start)) = generator.issue(&[], SYSTEM, &mut random) else {
        panic!("a generator waits for its first tick");
    };
    let early = first & 2 == 2;
    // Small limits on closes, so that inputs reach both sides of them.
    let close_limit = [0, 1, 3, INVALID_TOKEN_CLOSE_LIMIT][usize::from(first >> 2 & 3)];
    let mut endpoint = Endpoint::new(
        tokens,
        generator,
        random,
        TransportParameters::default(),
        validation,
        &[],
    )
    .unwrap();
    endpoint.set_invalid_token_close_limit(close_limit);
    let mut harness = Harness {
        endpoint,
        validation,
        addresses: [
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433)),
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 4433)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 4433)),
        ],
        time: Timestamp {
            monotonic: TIME,
            system: if early { SYSTEM } else { start },
        },
        start,
        routes: HashMap::new(),
        handles: Vec::new(),
        removed: Vec::new(),
        issued: Vec::new(),
        known: Vec::new(),
        close_limit,
        closes: 0,
        closes_start: Duration::ZERO,
    };
    while let Some(operation) = input.byte() {
        let done = match operation % 6 {
            0 | 1 => harness.long(&mut input),
            2 => harness.short(&mut input),
            3 => (|| {
                let raw_size = usize::from(input.byte()?) * 6;
                let address = usize::from(input.byte()? % 3);
                let datagram = input.bytes(raw_size.min(input.0.len()))?;
                harness.receive(&datagram, address, Expected::Any);
                Some(())
            })(),
            4 => (|| {
                let step = Duration::from_millis(u64::from(input.byte()?) * 100);
                harness.time.monotonic += step;
                harness.time.system = harness.time.system.max(start) + step;
                Some(())
            })(),
            _ => (|| {
                let choice = input.byte()?;
                // A handle removed before, and not given again, changes nothing.
                let stale = harness
                    .removed
                    .iter()
                    .copied()
                    .find(|handle| !harness.handles.contains(handle));
                if let (true, Some(handle)) = (choice & 0x80 == 0x80, stale) {
                    harness.endpoint.remove(handle);
                    assert_eq!(harness.endpoint.connection_count(), harness.handles.len());
                    return Some(());
                }
                if harness.handles.is_empty() {
                    return Some(());
                }
                let index = usize::from(choice) % harness.handles.len();
                let handle = harness.handles.swap_remove(index);
                harness.removed.push(handle);
                harness.endpoint.remove(handle);
                harness.routes.retain(|_, routed| *routed != handle);
                assert_eq!(harness.endpoint.connection_count(), harness.handles.len());
                Some(())
            })(),
        };
        if done.is_none() {
            return;
        }
    }
});
