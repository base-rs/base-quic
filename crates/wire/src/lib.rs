// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! QUIC's formats that need no keys or connection state, shared by Base's QUIC endpoints and its stateless router.
//!
//! - [`VarInt`]: variable-length integers ([RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000.html#section-16)).
//! - [`Header`]: the version-independent long and short headers of [RFC 8999](https://www.rfc-editor.org/rfc/rfc8999.html), read from borrowed bytes.
//! - [`VersionNegotiation`]: Version Negotiation packets, read and written into the caller's buffer.
//! - [`ConnectionId`] and [`Version`].
//!
//! Nothing here performs I/O, allocates, or depends on a TLS implementation or scheduler, so it serves any I/O model.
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

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod connection_id;
mod header;
mod var_int;
mod version;
mod version_negotiation;

pub use connection_id::{ConnectionId, ConnectionIdSizeError};
pub use header::{
    Header, HeaderError, LongHeader, LongPacketType, MINIMUM_INITIAL_DATAGRAM_SIZE, ShortHeader,
};
pub use var_int::{VarInt, VarIntRangeError};
pub use version::Version;
pub use version_negotiation::{VersionNegotiation, VersionNegotiationError};
