// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Nodes on a network, and a manual clock that runs them.

use crate::network::Network;
use base_quic::connection::DATAGRAM_SIZE;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

/// A participant in a simulation: an endpoint without I/O, which the simulation gives the datagrams that reach it and the passing of time.
pub trait Node {
    /// Takes a datagram from `from` that arrived at `time`.
    fn receive(&mut self, from: SocketAddr, datagram: &mut [u8], time: Duration);

    /// Writes the next datagram to send at `time` at the start of `output`, which holds [`DATAGRAM_SIZE`] bytes, returning where it goes and its size, or `None` if there is nothing to send now.
    fn send(&mut self, output: &mut [u8], time: Duration) -> Option<(SocketAddr, usize)>;

    /// When the node next needs [`on_deadline`](Self::on_deadline), if ever.
    fn deadline(&mut self) -> Option<Duration>;

    /// Takes the passing of time to `time`.
    fn on_deadline(&mut self, time: Duration);
}

/// The most steps a simulation takes at one instant before it decides a node is stuck there.
pub const STEPS_AT_ONCE_LIMIT: usize = 10_000;

/// The most datagrams a node sends in one step before the simulation decides it will never stop. It bounds one node's output at one instant, so that a server answering more than 5,000 clients whose first flights, of two datagrams each, arrive at once would stall it.
pub const DATAGRAMS_AT_ONCE_LIMIT: usize = 10_000;

/// Why a simulation stopped at an instant it could not move on from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stalled {
    /// The node's deadline stayed due for [`STEPS_AT_ONCE_LIMIT`] steps.
    Due {
        /// When.
        time: Duration,
        /// The first node whose deadline stayed due.
        node: usize,
    },
    /// The node sent [`DATAGRAMS_AT_ONCE_LIMIT`] datagrams in one step.
    Sending {
        /// When.
        time: Duration,
        /// The node.
        node: usize,
    },
    /// Datagrams kept arriving for [`STEPS_AT_ONCE_LIMIT`] steps, as between nodes that answer one another over links without delay.
    Arriving {
        /// When.
        time: Duration,
    },
}

impl fmt::Display for Stalled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Due { time, node } => write!(formatter, "node {node} stayed due at {time:?}"),
            Self::Sending { time, node } => {
                write!(formatter, "node {node} kept sending at {time:?}")
            }
            Self::Arriving { time } => write!(formatter, "datagrams kept arriving at {time:?}"),
        }
    }
}

impl std::error::Error for Stalled {}

/// A network and a manual clock, which run nodes the caller keeps, so that it can inspect them between runs.
pub struct Simulation {
    /// The network the nodes send on.
    pub network: Network,
    time: Duration,
    output: Box<[u8; DATAGRAM_SIZE]>,
}

impl Simulation {
    /// A simulation over `network`, at time zero.
    pub fn new(network: Network) -> Self {
        Self {
            network,
            time: Duration::ZERO,
            output: Box::new([0; DATAGRAM_SIZE]),
        }
    }

    /// The simulated time.
    pub fn time(&self) -> Duration {
        self.time
    }

    /// Runs `nodes`, node `i` at the network's address `i`, until nothing is on its way and no node has a deadline, or the next would be after `limit`, returning the time it stopped.
    ///
    /// Each step sends what every node has to send, moves the clock to the next arrival or deadline, delivers every datagram due by then in the order they were sent, and gives the time to every node whose deadline has come.
    ///
    /// # Errors
    ///
    /// [`Stalled`] if [`STEPS_AT_ONCE_LIMIT`] steps pass at one instant, or a node sends [`DATAGRAMS_AT_ONCE_LIMIT`] datagrams in one step.
    ///
    /// # Panics
    ///
    /// If there are more nodes than the network has, or a datagram arrives for a node past those given: `nodes` may be the network's first nodes, while the others have nothing to receive.
    pub fn run(
        &mut self,
        nodes: &mut [&mut dyn Node],
        limit: Duration,
    ) -> Result<Duration, Stalled> {
        assert!(
            nodes.len() <= self.network.addresses().len(),
            "more nodes than the network has"
        );
        let mut steps_at_once = 0;
        loop {
            for (index, node) in nodes.iter_mut().enumerate() {
                let mut sent_count = 0;
                while let Some((to, size)) = node.send(&mut self.output[..], self.time) {
                    self.network
                        .send(index, to, &self.output[..size], self.time);
                    sent_count += 1;
                    if sent_count == DATAGRAMS_AT_ONCE_LIMIT {
                        return Err(Stalled::Sending {
                            time: self.time,
                            node: index,
                        });
                    }
                }
            }
            let next = nodes
                .iter_mut()
                .filter_map(|node| node.deadline())
                .chain(self.network.next_arrival())
                .min();
            let Some(next) = next.filter(|&next| next <= limit) else {
                return Ok(self.time);
            };
            if next <= self.time {
                steps_at_once += 1;
                if steps_at_once == STEPS_AT_ONCE_LIMIT {
                    let time = self.time;
                    let node = nodes
                        .iter_mut()
                        .position(|node| node.deadline().is_some_and(|due| due <= time));
                    return Err(match node {
                        Some(node) => Stalled::Due { time, node },
                        None => Stalled::Arriving { time },
                    });
                }
            } else {
                steps_at_once = 0;
                self.time = next;
            }
            let time = self.time;
            while self.network.deliver(time, |to, from, datagram| {
                nodes[to].receive(from, datagram, time);
            }) {}
            for node in nodes.iter_mut() {
                if node.deadline().is_some_and(|due| due <= time) {
                    node.on_deadline(time);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
