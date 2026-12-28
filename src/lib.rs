// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Native QUIC transport for Base.
//!
//! The transport is in development. Its version-independent formats are in [`base_quic_wire`], which the stateless router shares.

#![no_std]
#![forbid(unsafe_code)]

pub use base_quic_wire as wire;
