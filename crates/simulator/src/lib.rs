// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A deterministic simulation of base-quic's connections, and quinn's, over an in-memory network.
//!
//! - [`Random`]: the seeded choices, which also stand in for base-quic's random sources.
//! - [`LinkConfiguration`]: how a link carries datagrams one way, with delay, jitter, loss, duplication, reordering and a bottleneck.
//! - [`Network`]: the nodes' addresses, a link each way between every two, and the datagrams on their way, which it can [trace](Network::trace).
//! - [`Simulation`]: a manual clock that runs [`Node`]s the caller keeps.
//! - [`Client`], [`Server`] and [`Quinn`]: the nodes, base-quic's client and server and quinn's endpoint, with [`Credentials`] made from the seed.
//!
//! A seed fixes the schedule, which is every datagram's time, size, destination and fate, and so every outcome, within one build of the simulator and its peers. It fixes every byte the peers choose a path by, among them every connection identifier, but not all the bytes: rustls and aws-lc choose their own randoms and key shares, and quinn its stateless reset and token keys, from the operating system, and no peer acts on those bytes but to encrypt and authenticate with them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod credentials;
mod link;
mod network;
mod node;
mod random;
mod simulation;

pub use credentials::{Credentials, SERVER_NAME};
pub use link::{Fate, LinkConfiguration};
pub use network::{Interference, Network, Record};
pub use node::{
    BaseConnection, CLIENT_ID_SIZE, Client, QUINN_ID_SIZE, QUINN_ORIGINAL_DESTINATION_SIZE, Quinn,
    QuinnConnection, RECEIVE_SLOT_COUNT, RECEIVE_SLOT_SIZE, RETRY_TOKEN_LIFETIME, SYSTEM_START,
    Server, StreamRecord,
};
pub use random::{MILLION, Random};
pub use simulation::{DATAGRAMS_AT_ONCE_LIMIT, Node, STEPS_AT_ONCE_LIMIT, Simulation, Stalled};
