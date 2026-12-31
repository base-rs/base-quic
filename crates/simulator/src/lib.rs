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
//! A seed fixes the schedule, which is every datagram's time, size, destination and fate, and so every outcome. It does not fix the bytes, since rustls and aws-lc choose their own key shares and client randoms.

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
    BaseConnection, CLIENT_ID_SIZE, Client, Quinn, QuinnConnection, RETRY_TOKEN_LIFETIME,
    SYSTEM_START, Server,
};
pub use random::{MILLION, Random};
pub use simulation::{Node, STEPS_AT_ONCE_LIMIT, Simulation, Stalled};
