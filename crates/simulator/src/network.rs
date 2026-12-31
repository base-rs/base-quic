// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! An in-memory network between nodes, a link each way between every two.

use crate::link::{Fate, Link, LinkConfiguration};
use crate::random::Random;
use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::collections::binary_heap::PeekMut;
use std::net::SocketAddr;
use std::time::Duration;

/// A datagram the network carried, and what became of it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Record {
    /// When it was sent.
    pub time: Duration,
    /// The index of the node that sent it.
    pub from: usize,
    /// The address it was sent to.
    pub to: SocketAddr,
    /// Its size in bytes, after any [`Interference`].
    pub size: usize,
    /// What became of it, or `None` if no node has the address or [`Interference`] dropped it.
    pub fate: Option<Fate>,
}

/// What can alter or drop datagrams as they are sent, before their links carry them: a fuzzer's, or a test's.
pub trait Interference {
    /// Takes a datagram from node `from` to `to`, which it may change, returning whether to send it.
    fn interfere(&mut self, from: usize, to: SocketAddr, datagram: &mut Vec<u8>) -> bool;
}

/// No interference.
impl Interference for () {
    fn interfere(&mut self, _: usize, _: SocketAddr, _: &mut Vec<u8>) -> bool {
        true
    }
}

/// A datagram on its way.
#[derive(Debug)]
struct InFlight {
    arrival: Duration,
    /// The order it was sent in, so that datagrams arriving at once arrive in that order.
    sequence: u64,
    from: usize,
    to: usize,
    datagram: Vec<u8>,
}

impl PartialEq for InFlight {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for InFlight {}

impl PartialOrd for InFlight {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for InFlight {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.arrival, self.sequence).cmp(&(other.arrival, other.sequence))
    }
}

/// An in-memory network: nodes by their addresses, a link each way between every two, and the datagrams on their way.
pub struct Network {
    addresses: Vec<SocketAddr>,
    /// The link from node `from` to node `to`, at `from × nodes + to`.
    links: Vec<Link>,
    in_flight: BinaryHeap<Reverse<InFlight>>,
    /// Buffers of datagrams delivered, for those sent next, so that the network allocates none once warm.
    free: Vec<Vec<u8>>,
    sequence: u64,
    trace: Option<Vec<Record>>,
    interference: Box<dyn Interference>,
}

impl Network {
    /// A network between nodes at `addresses`, every link carrying datagrams as `configuration` says, each with a random sequence of its own from `seed`.
    pub fn new(addresses: &[SocketAddr], configuration: LinkConfiguration, seed: u64) -> Self {
        let mut random = Random::new(seed);
        let count = addresses.len();
        let links = (0..count * count)
            .map(|_| Link::new(configuration, random.fork()))
            .collect();
        Self {
            addresses: addresses.to_vec(),
            links,
            in_flight: BinaryHeap::new(),
            free: Vec::new(),
            sequence: 0,
            trace: None,
            interference: Box::new(()),
        }
    }

    /// The addresses of the nodes, by index.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Sets how the link from node `from` to node `to` carries datagrams from now on.
    pub fn set_link(&mut self, from: usize, to: usize, configuration: LinkConfiguration) {
        let count = self.addresses.len();
        self.links[from * count + to].configuration = configuration;
    }

    /// Records every datagram sent from now on, in [`trace`](Self::trace).
    pub fn record(&mut self) {
        self.trace.get_or_insert_with(Vec::new);
    }

    /// The datagrams sent since [`record`](Self::record), in order.
    pub fn trace(&self) -> &[Record] {
        self.trace.as_deref().unwrap_or_default()
    }

    /// Sets what alters or drops datagrams as they are sent.
    pub fn set_interference(&mut self, interference: Box<dyn Interference>) {
        self.interference = interference;
    }

    /// Sends `datagram` from node `from` to `to` at `time`.
    pub fn send(&mut self, from: usize, to: SocketAddr, datagram: &[u8], time: Duration) {
        let mut buffer = self.free.pop().unwrap_or_default();
        buffer.clear();
        buffer.extend_from_slice(datagram);
        let index = self.addresses.iter().position(|address| *address == to);
        let fate = match index {
            Some(index) if self.interference.interfere(from, to, &mut buffer) => {
                let count = self.addresses.len();
                Some((
                    index,
                    self.links[from * count + index].carry(buffer.len(), time),
                ))
            }
            _ => None,
        };
        if let Some(trace) = &mut self.trace {
            trace.push(Record {
                time,
                from,
                to,
                size: buffer.len(),
                fate: fate.map(|(_, fate)| fate),
            });
        }
        let Some((to, Fate::Delivered(arrival, copy))) = fate else {
            self.free.push(buffer);
            return;
        };
        if let Some(copy) = copy {
            let mut duplicate = self.free.pop().unwrap_or_default();
            duplicate.clear();
            duplicate.extend_from_slice(&buffer);
            self.push(copy, from, to, duplicate);
        }
        self.push(arrival, from, to, buffer);
    }

    fn push(&mut self, arrival: Duration, from: usize, to: usize, datagram: Vec<u8>) {
        self.in_flight.push(Reverse(InFlight {
            arrival,
            sequence: self.sequence,
            from,
            to,
            datagram,
        }));
        self.sequence += 1;
    }

    /// When the next datagram arrives, if any is on its way.
    pub fn next_arrival(&self) -> Option<Duration> {
        self.in_flight
            .peek()
            .map(|Reverse(in_flight)| in_flight.arrival)
    }

    /// Delivers the next datagram due by `time` to `deliver`, with the index of the node it is for and the address it came from, returning whether there was one.
    pub fn deliver(
        &mut self,
        time: Duration,
        deliver: impl FnOnce(usize, SocketAddr, &mut [u8]),
    ) -> bool {
        let Some(next) = self.in_flight.peek_mut() else {
            return false;
        };
        if next.0.arrival > time {
            return false;
        }
        let Reverse(mut in_flight) = PeekMut::pop(next);
        deliver(
            in_flight.to,
            self.addresses[in_flight.from],
            &mut in_flight.datagram,
        );
        self.free.push(in_flight.datagram);
        true
    }
}

#[cfg(test)]
mod tests;
