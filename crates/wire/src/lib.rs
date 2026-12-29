// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! QUIC's formats that need no keys or connection state, shared by Base's QUIC endpoints and its stateless router.
//!
//! - [`VarInt`]: variable-length integers ([RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000.html#section-16)).
//! - [`Header`]: the version-independent long and short headers of [RFC 8999](https://www.rfc-editor.org/rfc/rfc8999.html), read from borrowed bytes.
//! - [`VersionNegotiation`]: Version Negotiation packets, read and written into the caller's buffer.
//! - [`LongPacket`]: the fields of QUIC version 1 and 2 long headers that header protection leaves readable, with the token and the length that bounds coalesced packets, and [`LongHeaderFields`] and [`ShortHeaderFields`] for senders.
//! - [`PacketNumber`]: packet numbers, truncated for sending and recovered on receipt.
//! - [`ConnectionId`] and [`Version`].
//! - Routable connection identifiers ([QUIC-LB](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html)): [`ConnectionIdGenerator`] issues them for a server, and [`ConnectionIdCodecs::route`] reads the server identifier back for a router, with the configurations in use indexed by [`Codepoint`].
//!
//! Nothing here performs I/O, allocates, or depends on a TLS implementation or scheduler, so it serves any I/O model. Randomness comes from a [`RandomSource`] the caller chooses: [`SystemRandom`] with the default `getrandom` feature, or a seeded one for deterministic simulation.
//!
//! ```
//! use base_quic_wire::{Header, Version, VersionNegotiation};
//!
//! let mut initial = [0u8; 1200];
//! initial[..15].copy_from_slice(&[0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 4, 1, 2, 3, 4, 3, 9, 8, 7, 0]);
//! let Ok(Header::Long(header)) = Header::parse(&initial, |_| None) else { unreachable!("a long header") };
//! assert!(header.needs_version_negotiation(|version| version == Version::V1));
//!
//! let mut answer = [0u8; 64];
//! let size = VersionNegotiation::encode_answer(&mut answer, &header, &[Version::V1, Version::reserved(0x5060_7080)], 0x40).unwrap();
//! let Ok(Header::Long(answer)) = Header::parse(&answer[..size], |_| None) else { unreachable!("a long header") };
//! let answer = VersionNegotiation::parse(answer).unwrap();
//! assert_eq!(answer.destination(), [9, 8, 7]);
//! assert_eq!(answer.versions().next(), Some(Version::V1));
//! ```
//!
//! A server and a router sharing a configuration:
//!
//! ```
//! # #[cfg(feature = "getrandom")] {
//! use base_quic_wire::{Codepoint, ConnectionIdCodec, ConnectionIdCodecs, ConnectionIdGenerator, Header, IssueError, RoutingConfiguration, ServerId, SystemRandom};
//!
//! let configuration = RoutingConfiguration::encrypted(Codepoint::new(0).unwrap(), [0x5c; 16]);
//! let server_id = ServerId::new(&[1, 2, 3]).unwrap();
//! let codec = ConnectionIdCodec::new(configuration).unwrap();
//! let now = || std::time::UNIX_EPOCH.elapsed().unwrap();
//! let mut generator = ConnectionIdGenerator::new(codec.clone(), server_id, now(), &mut SystemRandom).unwrap();
//! // A generator issues from the next second, so that it never shares one with an instance before it. Always pass the clock's current reading: issuing at the `NotBefore` time ahead of the clock would let a successor share the tick.
//! let identifier = loop {
//!     match generator.issue(&[], now(), &mut SystemRandom) {
//!         Ok(identifier) => break identifier,
//!         Err(IssueError::NotBefore(time)) => std::thread::sleep(time.saturating_sub(now())),
//!         Err(error) => panic!("{error}"),
//!     }
//! };
//!
//! let mut codecs = ConnectionIdCodecs::new();
//! codecs.insert(codec);
//! let mut packet = vec![0x40];
//! packet.extend_from_slice(&identifier);
//! packet.extend_from_slice(&[0; 32]);
//! let header = Header::parse(&packet, |rest| codecs.connection_id_size(rest)).unwrap();
//! assert_eq!(codecs.route(&header), Some(server_id));
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

// The `aes` crate's hardware backend fails to build for soft-float x86 targets, such as `x86_64-unknown-none` and the UEFI targets, where LLVM cannot generate its code; its software backend builds anywhere. For simplicity the guard covers every x86 target without SSE2, i586 among them, which would build but has no AES instructions to use.
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(target_feature = "sse2"),
    not(aes_backend = "soft")
))]
compile_error!(
    "build with RUSTFLAGS='--cfg aes_backend=\"soft\"' on x86 targets without SSE2, such as x86_64-unknown-none, which selects the aes crate's software backend"
);

#[cfg(test)]
extern crate std;

mod connection_id;
mod generator;
mod header;
mod hex;
mod long_packet;
mod packet_number;
mod random;
mod routing;
mod server_id;
mod var_int;
mod version;
mod version_negotiation;

pub use connection_id::{ConnectionId, ConnectionIdSizeError};
pub use generator::{ClockBehind, ConnectionIdGenerator, GeneratorError, IssueError, Remaining};
pub use header::{
    Header, HeaderError, LongHeader, LongPacketType, MINIMUM_INITIAL_DATAGRAM_SIZE, ShortHeader,
};
pub use long_packet::{
    LongHeaderFields, LongHeaderLayout, LongPacket, LongPacketError, RETRY_INTEGRITY_TAG_SIZE,
    RetryFields, ShortHeaderFields,
};
pub use packet_number::{PacketNumber, PacketNumberError};
pub use random::RandomSource;
#[cfg(feature = "getrandom")]
pub use random::SystemRandom;
pub use routing::{
    Codepoint, ConnectionIdCodec, ConnectionIdCodecs, Plaintext, RoutingConfiguration,
    RoutingConfigurationError, ServerIdProtection, is_unroutable,
};
pub use server_id::ServerId;
pub use var_int::{VarInt, VarIntRangeError};
pub use version::Version;
pub use version_negotiation::{VersionNegotiation, VersionNegotiationError};
