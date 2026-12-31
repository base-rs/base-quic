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

/// A simulation that stopped because the clock could not move on: a node kept asking for time at an instant that had come, or datagrams kept arriving at it, as between nodes that answer one another over links without delay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stalled {
    /// When.
    pub time: Duration,
    /// The first node whose deadline stayed due, or `None` if only datagrams kept the clock there.
    pub node: Option<usize>,
}

impl fmt::Display for Stalled {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.node {
            Some(node) => write!(formatter, "node {node} stayed due at {:?}", self.time),
            None => write!(formatter, "datagrams kept arriving at {:?}", self.time),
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
    /// [`Stalled`] if [`STEPS_AT_ONCE_LIMIT`] steps pass at one instant.
    pub fn run(
        &mut self,
        nodes: &mut [&mut dyn Node],
        limit: Duration,
    ) -> Result<Duration, Stalled> {
        let mut steps_at_once = 0;
        loop {
            for (index, node) in nodes.iter_mut().enumerate() {
                while let Some((to, size)) = node.send(&mut self.output[..], self.time) {
                    self.network
                        .send(index, to, &self.output[..size], self.time);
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
                    let node = nodes
                        .iter_mut()
                        .position(|node| node.deadline().is_some_and(|due| due <= self.time));
                    return Err(Stalled {
                        time: self.time,
                        node,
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
