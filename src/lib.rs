// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Native QUIC transport for Base.
//!
//! The transport is in development. Its version-independent formats and the routable connection identifiers it issues are in [`base_quic_wire`], which the stateless router shares; so far this crate adds:
//!
//! - [`frame`]: the frames of RFC 9000 and RFC 9221, read from decrypted payloads without copying and written into packets.
//! - [`transport_parameters`]: the parameters each endpoint sends in its handshake, with their defaults and checks.
//! - [`TransportErrorCode`]: the codes a connection closes with.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod error;
pub mod frame;
pub mod transport_parameters;

pub use base_quic_wire as wire;
pub use error::TransportErrorCode;
