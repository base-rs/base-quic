// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::link::LinkConfiguration;
use std::net::Ipv4Addr;

fn address(node: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, node), 443))
}

fn simulation(configuration: LinkConfiguration) -> Simulation {
    Simulation::new(Network::new(&[address(0), address(1)], configuration, 1))
}

/// A node that sends one datagram to node 1 when its timer fires, and keeps what it receives.
#[derive(Default)]
struct Timer {
    deadline: Option<Duration>,
    pending: bool,
    received: Vec<(SocketAddr, Vec<u8>, Duration)>,
}

impl Node for Timer {
    fn receive(&mut self, from: SocketAddr, datagram: &mut [u8], time: Duration) {
        self.received.push((from, datagram.to_vec(), time));
    }

    fn send(&mut self, output: &mut [u8], _: Duration) -> Option<(SocketAddr, usize)> {
        if !std::mem::take(&mut self.pending) {
            return None;
        }
        output[..4].copy_from_slice(b"tick");
        Some((address(1), 4))
    }

    fn deadline(&mut self) -> Option<Duration> {
        self.deadline
    }

    fn on_deadline(&mut self, time: Duration) {
        assert!(self.deadline.is_some_and(|deadline| deadline <= time));
        self.deadline = None;
        self.pending = true;
    }
}

#[test]
fn it_runs_until_nothing_is_due_or_the_limit() {
    let mut simulation = simulation(LinkConfiguration::delayed(Duration::from_millis(10)));
    let mut sender = Timer {
        deadline: Some(Duration::from_secs(5)),
        ..Timer::default()
    };
    let mut receiver = Timer::default();
    let limit = Duration::from_secs(1);
    assert_eq!(
        simulation.run(&mut [&mut sender, &mut receiver], limit),
        Ok(Duration::ZERO)
    );
    assert_eq!(simulation.time(), Duration::ZERO);
    // What falls due at the limit itself happens.
    let arrival = Duration::from_millis(5010);
    assert_eq!(
        simulation.run(&mut [&mut sender, &mut receiver], arrival),
        Ok(arrival)
    );
    assert_eq!(receiver.received, [(address(0), b"tick".to_vec(), arrival)]);
}

/// A node whose deadline stays due.
struct Stuck;

impl Node for Stuck {
    fn receive(&mut self, _: SocketAddr, _: &mut [u8], _: Duration) {}

    fn send(&mut self, _: &mut [u8], _: Duration) -> Option<(SocketAddr, usize)> {
        None
    }

    fn deadline(&mut self) -> Option<Duration> {
        Some(Duration::ZERO)
    }

    fn on_deadline(&mut self, _: Duration) {}
}

/// A node that answers every datagram with one of its own to where it came from, and starts with one to node 1.
struct Echo {
    started: bool,
    answer: Option<SocketAddr>,
}

impl Node for Echo {
    fn receive(&mut self, from: SocketAddr, _: &mut [u8], _: Duration) {
        self.answer = Some(from);
    }

    fn send(&mut self, output: &mut [u8], _: Duration) -> Option<(SocketAddr, usize)> {
        output[0] = 0;
        if !std::mem::replace(&mut self.started, true) {
            return Some((address(1), 1));
        }
        Some((self.answer.take()?, 1))
    }

    fn deadline(&mut self) -> Option<Duration> {
        None
    }

    fn on_deadline(&mut self, _: Duration) {}
}

#[test]
fn only_nodes_whose_deadlines_have_come_take_the_time() {
    let mut simulation = simulation(LinkConfiguration::IDEAL);
    let mut early = Timer {
        deadline: Some(Duration::from_secs(1)),
        ..Timer::default()
    };
    let mut late = Timer {
        deadline: Some(Duration::from_secs(5)),
        ..Timer::default()
    };
    // Each timer asserts that its deadline has come when it takes the time.
    simulation
        .run(&mut [&mut early, &mut late], Duration::from_secs(2))
        .unwrap();
    assert_eq!(early.deadline, None);
    assert_eq!(late.deadline, Some(Duration::from_secs(5)));
}

#[test]
fn a_node_that_stays_due_stalls_it() {
    let mut simulation = simulation(LinkConfiguration::IDEAL);
    // Node 0 has a deadline too, which has not come.
    let mut waiting = Timer {
        deadline: Some(Duration::from_secs(1)),
        ..Timer::default()
    };
    let stalled = simulation.run(&mut [&mut waiting, &mut Stuck], Duration::MAX);
    let stalled = stalled.unwrap_err();
    assert_eq!(
        stalled,
        Stalled::Due {
            time: Duration::ZERO,
            node: 1,
        }
    );
    assert_eq!(stalled.to_string(), "node 1 stayed due at 0ns");
}

#[test]
fn datagrams_that_keep_arriving_at_once_stall_it() {
    let mut simulation = simulation(LinkConfiguration::IDEAL);
    let mut first = Echo {
        started: false,
        answer: None,
    };
    let mut second = Echo {
        started: true,
        answer: None,
    };
    let stalled = simulation
        .run(&mut [&mut first, &mut second], Duration::MAX)
        .unwrap_err();
    assert_eq!(
        stalled,
        Stalled::Arriving {
            time: Duration::ZERO
        }
    );
    assert_eq!(stalled.to_string(), "datagrams kept arriving at 0ns");
}

/// A node whose deadline moves on a nanosecond every second time it comes, so that it takes two steps at each instant, `remaining` more times.
struct Ticking {
    deadline: Duration,
    remaining: usize,
    stayed: bool,
}

impl Node for Ticking {
    fn receive(&mut self, _: SocketAddr, _: &mut [u8], _: Duration) {}

    fn send(&mut self, _: &mut [u8], _: Duration) -> Option<(SocketAddr, usize)> {
        None
    }

    fn deadline(&mut self) -> Option<Duration> {
        (self.remaining > 0).then_some(self.deadline)
    }

    fn on_deadline(&mut self, _: Duration) {
        self.stayed = !self.stayed;
        if !self.stayed {
            self.deadline += Duration::from_nanos(1);
            self.remaining -= 1;
        }
    }
}

#[test]
fn steps_at_instants_that_move_on_are_counted_at_each_on_its_own() {
    let mut simulation = simulation(LinkConfiguration::IDEAL);
    let count = STEPS_AT_ONCE_LIMIT * 2;
    let mut ticking = Ticking {
        deadline: Duration::ZERO,
        remaining: count,
        stayed: false,
    };
    let end = simulation.run(&mut [&mut ticking, &mut Timer::default()], Duration::MAX);
    assert_eq!(end, Ok(Duration::from_nanos(count as u64 - 1)));
}

/// A node that never stops sending to node 0.
struct Endless;

impl Node for Endless {
    fn receive(&mut self, _: SocketAddr, _: &mut [u8], _: Duration) {}

    fn send(&mut self, output: &mut [u8], _: Duration) -> Option<(SocketAddr, usize)> {
        output[0] = 0;
        Some((address(0), 1))
    }

    fn deadline(&mut self) -> Option<Duration> {
        None
    }

    fn on_deadline(&mut self, _: Duration) {}
}

#[test]
fn a_node_that_never_stops_sending_stalls_it() {
    let mut simulation = simulation(LinkConfiguration::IDEAL);
    let stalled = simulation
        .run(&mut [&mut Timer::default(), &mut Endless], Duration::MAX)
        .unwrap_err();
    assert_eq!(
        stalled,
        Stalled::Sending {
            time: Duration::ZERO,
            node: 1,
        }
    );
    assert_eq!(stalled.to_string(), "node 1 kept sending at 0ns");
}

#[test]
#[should_panic(expected = "more nodes than the network has")]
fn more_nodes_than_the_network_has_are_refused() {
    let mut simulation = simulation(LinkConfiguration::IDEAL);
    let _ = simulation.run(
        &mut [
            &mut Timer::default(),
            &mut Timer::default(),
            &mut Timer::default(),
        ],
        Duration::MAX,
    );
}
