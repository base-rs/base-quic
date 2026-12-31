// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::random::MILLION;
use std::net::Ipv4Addr;

fn address(node: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, node), 443))
}

fn network(configuration: LinkConfiguration) -> Network {
    Network::new(&[address(0), address(1)], configuration, 1)
}

/// The datagrams due by `time`, with the node each is for and where it came from.
fn delivered(network: &mut Network, time: Duration) -> Vec<(usize, SocketAddr, Vec<u8>)> {
    let mut delivered = Vec::new();
    while network.deliver(time, |to, from, datagram| {
        delivered.push((to, from, datagram.to_vec()))
    }) {}
    delivered
}

#[test]
fn datagrams_arrive_in_the_order_they_were_sent() {
    let mut network = network(LinkConfiguration::IDEAL);
    assert_eq!(network.addresses(), [address(0), address(1)]);
    assert_eq!(network.next_arrival(), None);
    network.send(0, address(1), b"first", Duration::ZERO);
    network.send(1, address(0), b"second", Duration::ZERO);
    network.send(0, address(1), b"third", Duration::ZERO);
    assert_eq!(network.next_arrival(), Some(Duration::ZERO));
    assert_eq!(
        delivered(&mut network, Duration::ZERO),
        [
            (1, address(0), b"first".to_vec()),
            (0, address(1), b"second".to_vec()),
            (1, address(0), b"third".to_vec()),
        ]
    );
    assert_eq!(network.next_arrival(), None);
}

#[test]
fn a_datagram_arrives_no_sooner_than_its_link_delivers_it() {
    let delay = Duration::from_millis(10);
    let mut network = network(LinkConfiguration::delayed(delay));
    network.send(0, address(1), b"late", Duration::ZERO);
    assert!(delivered(&mut network, delay - Duration::from_nanos(1)).is_empty());
    assert_eq!(network.next_arrival(), Some(delay));
    assert_eq!(delivered(&mut network, delay).len(), 1);
}

#[test]
fn each_direction_has_its_own_link() {
    let mut network = network(LinkConfiguration::IDEAL);
    network.set_link(
        0,
        1,
        LinkConfiguration {
            loss_per_million: MILLION,
            ..LinkConfiguration::IDEAL
        },
    );
    network.send(0, address(1), b"lost", Duration::ZERO);
    network.send(1, address(0), b"kept", Duration::ZERO);
    assert_eq!(
        delivered(&mut network, Duration::ZERO),
        [(0, address(1), b"kept".to_vec())]
    );
}

#[test]
fn a_duplicate_arrives_as_well() {
    let mut network = network(LinkConfiguration {
        duplication_per_million: MILLION,
        ..LinkConfiguration::IDEAL
    });
    network.send(0, address(1), b"twice", Duration::ZERO);
    assert_eq!(
        delivered(&mut network, Duration::ZERO),
        [
            (1, address(0), b"twice".to_vec()),
            (1, address(0), b"twice".to_vec())
        ]
    );
}

#[test]
fn the_trace_records_every_datagram_sent_since_it_started() {
    let mut network = network(LinkConfiguration::IDEAL);
    network.send(0, address(1), b"unseen", Duration::ZERO);
    assert!(network.trace().is_empty());
    network.record();
    network.send(0, address(1), b"seen", Duration::from_secs(1));
    network.send(1, address(2), b"nowhere", Duration::from_secs(2));
    let second = Duration::from_secs(1);
    assert_eq!(
        network.trace(),
        [
            Record {
                time: second,
                from: 0,
                to: address(1),
                size: 4,
                fate: Some(Fate::Delivered(second, None)),
            },
            Record {
                time: Duration::from_secs(2),
                from: 1,
                to: address(2),
                size: 7,
                fate: None,
            },
        ]
    );
    // Of the three sent, the one to an address no node has is never delivered.
    assert_eq!(delivered(&mut network, second * 2).len(), 2);
}

/// Drops node 0's datagrams, and doubles the others'.
struct Doubling;

impl Interference for Doubling {
    fn interfere(&mut self, from: usize, _: SocketAddr, datagram: &mut Vec<u8>) -> bool {
        datagram.extend_from_within(..);
        from != 0
    }
}

#[test]
fn interference_alters_and_drops_datagrams_before_their_links() {
    let mut network = network(LinkConfiguration::IDEAL);
    network.record();
    network.set_interference(Box::new(Doubling));
    network.send(0, address(1), b"dropped", Duration::ZERO);
    network.send(1, address(0), b"ab", Duration::ZERO);
    assert_eq!(
        delivered(&mut network, Duration::ZERO),
        [(0, address(1), b"abab".to_vec())]
    );
    assert_eq!(network.trace()[0].fate, None);
    assert_eq!(network.trace()[1].size, 4);
}

#[test]
fn datagrams_on_their_way_order_by_arrival_then_by_when_they_were_sent() {
    let in_flight = |arrival, sequence| InFlight {
        arrival: Duration::from_millis(arrival),
        sequence,
        from: 0,
        to: 1,
        datagram: Vec::new(),
    };
    assert!(in_flight(1, 9) < in_flight(2, 0));
    assert!(in_flight(1, 0) < in_flight(1, 1));
    assert_eq!(in_flight(1, 1), in_flight(1, 1));
    assert_ne!(in_flight(1, 1), in_flight(1, 2));
    assert_eq!(
        in_flight(1, 1).partial_cmp(&in_flight(1, 1)),
        Some(Ordering::Equal)
    );
}

#[test]
fn the_buffers_of_datagrams_delivered_carry_those_sent_next() {
    let mut network = network(LinkConfiguration::IDEAL);
    network.send(0, address(1), b"first", Duration::ZERO);
    assert!(network.free.is_empty());
    delivered(&mut network, Duration::ZERO);
    assert_eq!(network.free.len(), 1);
    network.send(0, address(1), b"second", Duration::ZERO);
    assert!(network.free.is_empty());
    let datagrams = delivered(&mut network, Duration::ZERO);
    assert_eq!(datagrams, [(1, address(0), b"second".to_vec())]);
    assert_eq!(network.free.len(), 1);
}
