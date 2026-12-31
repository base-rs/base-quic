// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A server's endpoint, without I/O: it routes each datagram to the connection it belongs to by its destination connection identifier, accepts new connections from clients' first Initial packets, and answers those it does not accept with Version Negotiation, a Retry or a close ([RFC 9000 §5.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-5.2)).
//!
//! The caller passes each datagram from a client to [`Endpoint::receive`], with the client's address and the time, and acts on what it returns: it passes the datagram to the connection a [`Handle`] names, keeps a connection the endpoint accepted, which has taken its datagram already, or sends the answer the endpoint wrote back to the address. It keeps its connections itself, at their handles' [`index`](Handle::index), and calls [`remove`](Endpoint::remove) once it has discarded one.
//!
//! Every identifier the endpoint gives a connection comes from its [`ConnectionIdGenerator`], so that the server's load balancer, if any, routes the client's packets to it ([QUIC-LB](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html)). A client's Initial packets carry the identifier the client chose until it hears from the server, so the endpoint routes that one too, for the connection's life. A Retry's identifier, which the client's next Initial packets carry, must bring them to the server that sent the Retry, since only it accepts its tokens. When a load balancer routed the client's first Initial packet by its addresses, it routes the next ones so too, so the identifier is unroutable ([QUIC-LB §3.2](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-3.2)) and costs one AES block. When the client's identifier has this endpoint's codepoint and is long enough to decode, the balancer may have routed it by decoding, so the Retry takes an identifier from the generator, which routes back here. A client chooses such an identifier by chance at most one time in eight, and an attacker every time, which costs the endpoint the generator's work for each Retry. During a configuration's rotation the endpoint knows only its own codepoint, so a client's identifier of the other may still be routed elsewhere.
//!
//! # What an attacker can make it do
//!
//! Anyone can send an endpoint datagrams from any address. The checks that need no keys run first, and the endpoint keeps no state for a datagram unless a client's Initial packet opens under its Initial keys, and leaves the connection more to do than drain. An answer is never larger than the datagram it answers, so none amplifies an attack on the address, and answers to Version Negotiation, packets too short to start a connection, and packets for unknown connections are never sent ([RFC 9000 §6.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-6.1), [§14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1)). With [`AddressValidation::Always`], an Initial packet without a valid token costs a Retry, and one with a token marked as a Retry token that fails costs the Initial keys and a close, up to [`INVALID_TOKEN_CLOSE_LIMIT`] a second unless set otherwise, and is dropped past it. With [`AddressValidation::Never`], one costs a TLS session, which the endpoint discards at once if its packet does not open, having started it before opening the packet, as the connection does; anyone can seal an Initial packet that opens, so that order costs an attacker nothing. A connection whose handshake hears nothing for ten seconds closes itself, so an attacker keeps the endpoint holding as many as it sends Initial packets that open in ten seconds: about a million at 100,000 a second. Under `Never`, nothing yet limits their count.

use crate::TransportErrorCode;
use crate::connection::{Connection, DATAGRAM_SIZE, State};
use crate::frame::{ConnectionClose, Frame};
use crate::protection::{self, PROTECTED_SIZE_LOWER_LIMIT, TAG_SIZE, tls_version};
use crate::retry::{PSEUDO_PACKET_PREFIX_SIZE, RetryTokens, TokenError};
use crate::tls::{QuicAccept, QuicSession};
use crate::transport_parameters::TransportParameters;
use crate::wire::{
    Codepoint, ConnectionId, ConnectionIdGenerator, Header, LongHeaderFields, LongPacket,
    LongPacketType, PacketNumber, RandomSource, ServerIdProtection, Version, VersionNegotiation,
};
use aes::{
    Aes128,
    cipher::{Array, BlockCipherEncrypt, KeyInit},
};
use base_buffer::OwnedBuffer;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::time::Duration;

#[cfg(test)]
mod tests;

/// The versions an endpoint accepts, which its Version Negotiation packets list.
pub const VERSIONS: [Version; 2] = [Version::V1, Version::V2];

/// The fewest bytes of a client's destination identifier in its first Initial packet ([RFC 9000 §7.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2)).
const ORIGINAL_DESTINATION_SIZE_LOWER_LIMIT: usize = 8;

/// The size of a Retry's identifier.
const RETRY_ID_SIZE: usize = 12;

/// The first octet of a Retry's identifier: QUIC-LB's unroutable codepoint, and the size of the rest.
const RETRY_ID_FIRST_OCTET: u8 = 0b111 << 5 | (RETRY_ID_SIZE - 1) as u8;

/// Retry packets' identifiers: each an AES block over a count, under a key of the endpoint's own, cut to size, so that the endpoint gives each client it asks to retry its own, which no one else can predict. Unlike the generator's, they carry no tick, as an instance's key is its own, and need not route.
struct RetryIds {
    aes: Aes128,
    count: u64,
}

impl RetryIds {
    fn new(random: &mut impl RandomSource) -> Self {
        let mut key = [0u8; 16];
        random.fill(&mut key);
        Self {
            aes: Aes128::new(&key.into()),
            count: 0,
        }
    }

    /// The next, which is never the client's `destination` ([RFC 9000 §17.2.5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.1)). One may equal an identifier already routed, by a chance of about 2⁻⁸⁸ a pair, which no one without the key can aim for: the client's Initial packets then go to that connection, which derives the same Initial keys, so they open there and may close it. At that chance it is harmless, but it is why the identifiers are not shorter.
    #[inline]
    fn next(&mut self, destination: &[u8]) -> ConnectionId {
        self.count += 1;
        let mut block = Array::from(u128::from(self.count).to_be_bytes());
        self.aes.encrypt_block(&mut block);
        let mut bytes = [RETRY_ID_FIRST_OCTET; RETRY_ID_SIZE];
        bytes[1..].copy_from_slice(&block[..RETRY_ID_SIZE - 1]);
        // Equal only by a chance of 2⁻⁸⁸, which changing a bit settles.
        bytes[RETRY_ID_SIZE - 1] ^= u8::from(bytes[..] == *destination);
        ConnectionId::new(&bytes).expect("a Retry's identifier is under 20 bytes")
    }
}

/// The closes with `INVALID_TOKEN` an endpoint sends a second unless [set otherwise](Endpoint::set_invalid_token_close_limit): each costs about what accepting a connection does, and anyone can forge the packets that ask for one, so past this the endpoint drops them, as [RFC 9000 §8.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2) allows. A thousand a second is under a millisecond of work.
pub const INVALID_TOKEN_CLOSE_LIMIT: u32 = 1000;

/// Counts what an endpoint does a second, by the times it is given.
struct Budget {
    limit: u32,
    used: u32,
    /// The start of the current second.
    start: Duration,
}

impl Budget {
    /// Takes one at `time`, unless the second's are used. A time a second or more from the second's start, either way, starts another, so that one reading far ahead does not hold the window.
    fn take(&mut self, time: Duration) -> bool {
        if time.abs_diff(self.start) >= Duration::from_secs(1) {
            self.start = time;
            self.used = 0;
        }
        if self.used >= self.limit {
            return false;
        }
        self.used += 1;
        true
    }
}

/// Whether an endpoint validates a client's address with a Retry before it accepts the connection ([RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AddressValidation {
    /// Every connection: an Initial packet without a valid Retry token is answered with a Retry, which costs the endpoint no state and the client a round trip.
    Always,
    /// None: every Initial packet that opens starts a connection, which sends at most three times what it receives until the client's first Handshake packet validates its address.
    Never,
}

/// The time a datagram arrived, on both of the endpoint's clocks.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Timestamp {
    /// The caller's monotonic clock, as a duration since an epoch of its choosing, which its connections and Retry tokens share.
    pub monotonic: Duration,
    /// The wall clock, as a duration since the Unix epoch, which the [`ConnectionIdGenerator`] issues identifiers by.
    pub system: Duration,
}

/// The name an endpoint gives a connection it accepted, until the caller [removes](Endpoint::remove) it.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Handle(u32);

impl Handle {
    /// A small number, unique among the endpoint's connections, at which the caller may keep the connection; the endpoint reuses the numbers of connections removed.
    #[inline]
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// What a datagram is for.
pub enum Received<S: QuicSession> {
    /// The connection with this handle, to which the caller passes the datagram, as the buffer it was received into.
    Connection(Handle),
    /// A new connection, with this handle, which has taken the datagram.
    Accepted(Handle, Box<Connection<S>>),
    /// The answer the endpoint wrote in this part of the output, Version Negotiation, a Retry or a close, which the caller sends to the datagram's address.
    Answer(Range<usize>),
    /// Nothing: the datagram is dropped.
    Dropped,
}

/// A server's endpoint: the connections' routes, and what it needs to accept more.
pub struct Endpoint<A: QuicAccept, R: RandomSource> {
    tokens: RetryTokens<A>,
    generator: ConnectionIdGenerator,
    retry_ids: RetryIds,
    random: R,
    parameters: TransportParameters,
    validation: AddressValidation,
    /// The bytes after the nonce of every identifier the endpoint issues.
    server_use: Vec<u8>,
    routes: HashMap<ConnectionId, Handle>,
    /// The two identifiers that route to each connection, its own and the one its client chose, which may be the same; `None` for a handle not in use.
    connections: Vec<Option<[ConnectionId; 2]>>,
    free: Vec<u32>,
    closes: Budget,
}

impl<A: QuicAccept, R: RandomSource> Endpoint<A, R> {
    /// An endpoint that accepts connections with `tokens`' provider, which also seals its Retry tokens, issuing identifiers from `generator` with `server_use` after their nonces, and giving them `parameters`, the server's transport parameters but for the identifiers, which each connection sets. `random`, which must be unpredictable, gives the generator's random bits, the token keys' secrets, the key of Retry packets' identifiers, and Version Negotiation's unused bits.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `server_use` is not the size `generator`'s configuration gives, or `parameters` are ones a connection refuses, as [`Connection::accept`] does.
    pub fn new(
        tokens: RetryTokens<A>,
        generator: ConnectionIdGenerator,
        mut random: R,
        parameters: TransportParameters,
        validation: AddressValidation,
        server_use: &[u8],
    ) -> io::Result<Self> {
        if server_use.len() != generator.codec().configuration().server_use_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server use bytes of another size than the configuration's",
            ));
        }
        crate::connection::check_server_parameters(&parameters)?;
        Ok(Self {
            tokens,
            generator,
            retry_ids: RetryIds::new(&mut random),
            random,
            parameters,
            validation,
            server_use: server_use.to_vec(),
            routes: HashMap::new(),
            connections: Vec::new(),
            free: Vec::new(),
            closes: Budget {
                limit: INVALID_TOKEN_CLOSE_LIMIT,
                used: 0,
                start: Duration::ZERO,
            },
        })
    }

    /// Sets how many closes with `INVALID_TOKEN` the endpoint sends a second, by its monotonic clock, dropping the Initial packets that would ask for more; zero drops them all, and [`u32::MAX`] is in effect no limit. [`INVALID_TOKEN_CLOSE_LIMIT`] until set.
    ///
    /// The limit is the endpoint's, not each address's, so an attacker sending as many forged tokens a second uses it up. A client whose token then fails, as after its address changed between the Retry and its next Initial packet, hears no close and waits out its handshake's idle limit instead.
    pub fn set_invalid_token_close_limit(&mut self, limit: u32) {
        self.closes.limit = limit;
    }

    /// The generator the endpoint issues identifiers from, for its [`remaining`](ConnectionIdGenerator::remaining) nonces and [`clock_behind`](ConnectionIdGenerator::clock_behind): every accepted connection, and every Retry to an identifier a load balancer could decode, spends a nonce, and anyone can send those.
    pub fn generator(&self) -> &ConnectionIdGenerator {
        &self.generator
    }

    /// The count of connections the endpoint routes to.
    pub fn connection_count(&self) -> usize {
        self.connections.len() - self.free.len()
    }

    /// Takes a datagram that arrived from `address` at `time`, returning what it is for, and writing any answer into `output`; an answer is never longer than the datagram.
    ///
    /// A datagram whose destination identifier routes to a connection goes to it, whatever it holds. A client's Initial packet in a datagram of at least [`DATAGRAM_SIZE`] bytes, to an identifier that routes nowhere, of at least 8 bytes, may start a connection:
    ///
    /// - with a Retry token this endpoint issued to the address, it does, its address validated;
    /// - with one it issued, but that it does not accept, it is answered with a close with `INVALID_TOKEN`, if it opens ([§8.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2)), up to the [limit](Self::set_invalid_token_close_limit) a second, and dropped past it;
    /// - with no token, or another server's, it is answered with a Retry under [`AddressValidation::Always`], and otherwise does.
    ///
    /// A long header of a version this endpoint does not accept, in a datagram of at least that size, is answered with Version Negotiation listing [`VERSIONS`]. Everything else is dropped.
    pub fn receive(
        &mut self,
        datagram: &mut [u8],
        address: SocketAddr,
        time: Timestamp,
        output: &mut [u8; DATAGRAM_SIZE],
    ) -> Received<A::Session> {
        let identifier_size = self.generator.codec().connection_id_size();
        let Ok(header) = Header::parse(datagram, |_| Some(identifier_size)) else {
            return Received::Dropped;
        };
        let header = match header {
            Header::Short(short) => return self.route(short.destination()),
            Header::Long(long) => long,
        };
        if let Some(handle) = self.routed(header.destination()) {
            return Received::Connection(handle);
        }
        let version = header.version();
        // Version Negotiation is never answered, and only a datagram large enough to start a connection is (§6.1).
        if version == Version::NEGOTIATION || datagram.len() < DATAGRAM_SIZE {
            return Received::Dropped;
        }
        if tls_version(version).is_none() {
            let mut unused = [0];
            self.random.fill(&mut unused);
            let size = VersionNegotiation::encode_answer(output, &header, &VERSIONS, unused[0])
                .expect("two versions and identifiers of at most 255 bytes each fit a datagram");
            return Received::Answer(0..size);
        }
        let Ok(packet) = LongPacket::parse(header) else {
            return Received::Dropped;
        };
        if packet.packet_type() != LongPacketType::Initial {
            return Received::Dropped;
        }
        let destination = ConnectionId::new(header.destination())
            .expect("LongPacket::parse refuses identifiers longer than 20 bytes");
        // An identifier the client chose must be at least 8 bytes (§7.2), and so are this endpoint's Retries': 12 bytes, or the generator's, whose nonces are at least 6. So a shorter one is dropped before its token costs anything.
        if destination.len() < ORIGINAL_DESTINATION_SIZE_LOWER_LIMIT {
            return Received::Dropped;
        }
        let token = packet.token();
        let original_destination = if token.is_empty() {
            None
        } else {
            match self
                .tokens
                .validate(token, &header, address, time.monotonic)
            {
                Ok(original_destination) => Some(original_destination),
                Err(TokenError::Unrecognised) => None,
                Err(TokenError::Invalid) => {
                    if !self.closes.take(time.monotonic) {
                        return Received::Dropped;
                    }
                    let opened = Opened {
                        version,
                        destination,
                        source: ConnectionId::new(header.source())
                            .expect("LongPacket::parse refuses identifiers longer than 20 bytes"),
                        packet_number_offset: packet.packet_number_offset(),
                        size: packet.packet().len(),
                    };
                    return match self.close_invalid_token(opened, datagram, output) {
                        Some(size) => Received::Answer(0..size),
                        None => Received::Dropped,
                    };
                }
            }
        };
        if original_destination.is_none() && self.validation == AddressValidation::Always {
            // One from the generator equals the client's destination only by a chance no one can aim for, and `retry` then refuses it (§17.2.5.1), so it is dropped.
            let source = if self.decodes(&destination) {
                let Ok(source) =
                    self.generator
                        .issue(&self.server_use, time.system, &mut self.random)
                else {
                    return Received::Dropped;
                };
                source
            } else {
                self.retry_ids.next(&destination)
            };
            return match self.tokens.retry(
                &mut self.random,
                &header,
                &source,
                address,
                time.monotonic,
                output,
            ) {
                Ok(retry) => Received::Answer(
                    PSEUDO_PACKET_PREFIX_SIZE..PSEUDO_PACKET_PREFIX_SIZE + retry.len(),
                ),
                Err(_) => Received::Dropped,
            };
        }
        self.accept(datagram, destination, original_destination, time)
    }

    /// Accepts a connection from a client's Initial packet to `destination` at the start of `datagram`, validated with a Retry for `original_destination` if any, unless the packet does not open. Out of line, so that the paths that route or answer keep a small frame.
    #[inline(never)]
    fn accept(
        &mut self,
        datagram: &mut [u8],
        destination: ConnectionId,
        original_destination: Option<ConnectionId>,
        time: Timestamp,
    ) -> Received<A::Session> {
        // A Retry token replayed from its address within its lifetime, after the connection was removed, starts another, as the client retrying would; packets to the Retry's identifier then go to that one.
        let Ok(local_id) = self
            .generator
            .issue(&self.server_use, time.system, &mut self.random)
        else {
            // RFC 9000 §5.2.2 would have the endpoint refuse with CONNECTION_REFUSED; until the generator's first tick, or once its nonces run out, it drops, which costs less and keeps no state.
            return Received::Dropped;
        };
        // Only an identifier that collided by chance with another connection's would be routed already.
        if self.routes.contains_key(&local_id) {
            return Received::Dropped;
        }
        let Ok(Header::Long(header)) = Header::parse(datagram, |_| None) else {
            unreachable!("receive parsed the datagram's long header");
        };
        let Ok(connection) = Connection::accept(
            self.tokens.provider(),
            &header,
            &self.parameters,
            local_id,
            original_destination,
            time.monotonic,
        ) else {
            return Received::Dropped;
        };
        let mut connection = Box::new(connection);
        // Copied, once for each connection accepted, so that the connection takes it as it takes every other.
        connection.receive(OwnedBuffer::from(datagram.to_vec()), time.monotonic);
        // A datagram whose Initial packet does not open leaves no state, nor one that closed the connection, which then has nothing to send.
        if !connection.has_processed()
            || matches!(connection.state(), State::Draining | State::Closed)
        {
            return Received::Dropped;
        }
        let handle = match self.free.pop() {
            Some(index) => {
                self.connections[index as usize] = Some([local_id, destination]);
                Handle(index)
            }
            None => {
                let index = u32::try_from(self.connections.len())
                    .expect("fewer than 2³² connections, which would need terabytes");
                self.connections.push(Some([local_id, destination]));
                Handle(index)
            }
        };
        self.routes.insert(local_id, handle);
        self.routes.insert(destination, handle);
        Received::Accepted(handle, connection)
    }

    /// Forgets the routes to the connection with `handle`, once the caller has discarded it, and lets the endpoint give its handle to another; a handle not in use changes nothing.
    pub fn remove(&mut self, handle: Handle) {
        let Some(identifiers) = self
            .connections
            .get_mut(handle.index())
            .and_then(Option::take)
        else {
            return;
        };
        // A connection's identifiers route to it alone, and may be one identifier twice.
        for identifier in identifiers {
            self.routes.remove(&identifier);
        }
        self.free.push(handle.0);
    }

    /// Where a short header's destination identifier routes.
    #[inline]
    fn route(&self, destination: &[u8]) -> Received<A::Session> {
        match self.routed(destination) {
            Some(handle) => Received::Connection(handle),
            None => Received::Dropped,
        }
    }

    /// Whether a load balancer could have routed a client's Initial packet to `destination` by decoding it under this endpoint's configuration: it has the configuration's codepoint, and under encryption holds its plaintext. Under clear text a balancer reads the server identifier from the first octets ([QUIC-LB §5.5](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.5)), and may read a shorter one than this server's, of as little as 1 byte, so any identifier of the codepoint here, at least 8 bytes, could decode. A Retry then has an identifier from the generator, which routes the client's next Initial packets here too; otherwise the balancer routes both by their addresses.
    #[inline]
    fn decodes(&self, destination: &[u8]) -> bool {
        let codec = self.generator.codec();
        let configuration = codec.configuration();
        destination.first().and_then(|&octet| Codepoint::of(octet)) == Some(configuration.codepoint)
            && match configuration.protection {
                ServerIdProtection::ClearText => true,
                ServerIdProtection::Encrypted(_) => destination.len() > codec.plaintext_size(),
            }
    }

    #[inline]
    fn routed(&self, destination: &[u8]) -> Option<Handle> {
        self.routes.get(destination).copied()
    }

    /// Writes into `output` an Initial packet with a CONNECTION_CLOSE frame carrying `INVALID_TOKEN`, answering the client's Initial packet `opened` describes, at the start of `datagram`, if it opens under the Initial keys for its destination identifier, returning its size. The endpoint keeps no state for it: it is the only packet of that connection the endpoint sends, numbered 0. Out of line, as for [`accept`](Self::accept).
    #[inline(never)]
    fn close_invalid_token(
        &self,
        opened: Opened,
        datagram: &mut [u8],
        output: &mut [u8; DATAGRAM_SIZE],
    ) -> Option<usize> {
        let provider = self.tokens.provider();
        let tls = tls_version(opened.version).expect("the endpoint accepts only versions 1 and 2");
        let keys = provider.initial_keys(tls, &opened.destination).ok()?;
        let packet = &mut datagram[..opened.size];
        let header = protection::remove_header_protection(
            &keys.remote.header,
            None,
            opened.packet_number_offset,
            packet,
        )
        .expect("LongPacket::parse refuses a Length shorter than a sample, and the first packet number is 0 to 2³²");
        protection::open(&keys.remote.packet, header, packet).ok()?;
        let layout = LongHeaderFields {
            version: opened.version,
            packet_type: LongPacketType::Initial,
            destination: &opened.source,
            source: &opened.destination,
            token: &[],
            packet_number_size: 1,
            fixed_bit: true,
        }
        .encode(output)
        .expect(
            "a long header without a token, with identifiers of at most 20 bytes, fits a datagram",
        );
        let packet_number_offset = layout.packet_number_offset();
        let payload_start = packet_number_offset + 1;
        let close = Frame::ConnectionClose(ConnectionClose {
            error_code: TransportErrorCode::INVALID_TOKEN.0,
            frame_type: Some(0),
            reason: &[],
        });
        let payload_end = payload_start
            + close
                .encode(&mut output[payload_start..])
                .expect("a close without a reason fits a datagram after a header");
        // The packet number's byte and the frame's four reach past the sample's start, so the packet needs no padding (RFC 9001 §5.4.2).
        let end = payload_end + TAG_SIZE;
        debug_assert!(end >= packet_number_offset + PROTECTED_SIZE_LOWER_LIMIT);
        let packet = &mut output[..end];
        layout
            .set_length(packet, end - packet_number_offset)
            .expect("the packet number and payload are at least a sample and at most a datagram");
        protection::seal(
            &keys.local,
            PacketNumber::new(0).expect("0 is a packet number"),
            packet_number_offset,
            packet,
        )
        .ok()?;
        Some(end)
    }
}

impl<S: QuicSession> std::fmt::Debug for Received<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Received::Connection(handle) => {
                formatter.debug_tuple("Connection").field(handle).finish()
            }
            Received::Accepted(handle, _) => formatter
                .debug_tuple("Accepted")
                .field(handle)
                .finish_non_exhaustive(),
            Received::Answer(range) => formatter.debug_tuple("Answer").field(range).finish(),
            Received::Dropped => formatter.write_str("Dropped"),
        }
    }
}

impl<A: QuicAccept, R: RandomSource> std::fmt::Debug for Endpoint<A, R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Endpoint")
            .field("tokens", &self.tokens)
            .field("generator", &self.generator)
            .field("validation", &self.validation)
            .field("connection_count", &self.connection_count())
            .finish_non_exhaustive()
    }
}

/// What a client's Initial packet with a token the endpoint does not accept shows before it opens.
struct Opened {
    version: Version,
    destination: ConnectionId,
    source: ConnectionId,
    packet_number_offset: usize,
    /// The packet's size, from the datagram's start.
    size: usize,
}
