// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Native QUIC transport for Base.
//!
//! The transport is in development. Its version-independent formats and the routable connection identifiers it issues are in [`base_quic_wire`], which the stateless router shares; so far this crate adds:
//!
//! - [`frame`]: the frames of RFC 9000 and RFC 9221, read from decrypted payloads without copying and written into packets.
//! - [`transport_parameters`]: the parameters each endpoint sends in its handshake, with their defaults and checks.
//! - [`TransportErrorCode`]: the codes a connection closes with.
//! - [`protection`]: packet and header protection, in place, with the keys of a [`tls`] provider.
//! - [`crypto`]: a connection's handshake and keys: its CRYPTO streams, the keys of each encryption level until they are discarded, and 1-RTT key updates.
//! - [`retry`]: Retry packets, which a server answers a client's first Initial packet with to validate its address, the tokens they carry, and a client's check of them.
//! - [`ack`]: the packets received in each packet number space, which a connection drops duplicates of and acknowledges, in bounded state.
//! - [`stream`]: streams' identifiers, and the receiving halves of those the peer opens, kept as windows of the datagrams that carried them, within the windows the connection gives.
//! - [`connection`]: a connection over datagrams, without I/O: its handshake, the packets that carry it, its streams, and how it closes.
//! - [`endpoint`]: a server's endpoint, without I/O: it routes datagrams to their connections, accepts new ones, and answers the rest with Version Negotiation, a Retry or a close.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ack;
pub mod connection;
pub mod crypto;
pub mod endpoint;
mod error;
pub mod frame;
pub mod protection;
pub mod retry;
pub mod stream;
#[cfg(test)]
mod support;
pub mod transport_parameters;

/// QUIC's provider-neutral TLS interface, from base-endpoint: the providers a connection's handshake and keys come from.
pub use base_endpoint::tls::quic as tls;
pub use base_quic_wire as wire;
pub use error::TransportErrorCode;
