// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Handshakes and closes between base-quic's peers, and with quinn's, over the simulated network.

mod support;

use base_quic::connection::{Close, ConnectionError, State};
use base_quic::endpoint::AddressValidation;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::VarInt;
use base_quic::wire::Version;
use base_quic_simulator::{
    Client, Fate, Interference, LinkConfiguration, MILLION, Server, Simulation,
};
use std::net::SocketAddr;
use std::time::Duration;
use support::*;

/// Long enough after its start for a handshake over the links here to complete, and short of quinn's idle timeout of 30 seconds.
const HANDSHAKE: Duration = Duration::from_secs(5);

fn closed_with(error_code: u64, reason: &[u8]) -> Option<ConnectionError> {
    Some(ConnectionError::Remote(Close {
        error_code,
        frame_type: None,
        reason: reason.to_vec(),
    }))
}

fn our_peers_complete_a_handshake_and_close_with(validation: AddressValidation) {
    let (mut simulation, credentials, mut random) = simulation(1, 1, LinkConfiguration::IDEAL);
    let observed = FirstOctets::default();
    simulation
        .network
        .set_interference(Box::new(observed.clone()));
    let mut client = client(&credentials, &mut random);
    let mut server = server(&credentials, &mut random, validation);
    let time = finish(&mut simulation, &mut [&mut server, &mut client]);
    assert_eq!(client.connection.state(), State::Established);
    assert!(client.connection.is_handshake_confirmed());
    let accepted: Vec<_> = server.connections().collect();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].state(), State::Established);
    assert!(accepted[0].is_handshake_confirmed());
    let retries = observed
        .0
        .borrow()
        .iter()
        .filter(|(from, first)| *from == 0 && is_retry(*first))
        .count();
    // A stateless server answers each datagram of the client's first flight, which is two, since the ClientHello's key shares make it longer than one; the client takes the first.
    assert_eq!(retries > 0, validation == AddressValidation::Always);

    client.connection.close(VarInt::from_u32(3), b"bye", time);
    finish(&mut simulation, &mut [&mut server, &mut client]);
    assert_eq!(client.connection.state(), State::Closed);
    assert_eq!(server.connections().count(), 0);
    assert_eq!(server.endpoint.connection_count(), 0);
    assert_eq!(server.closed.len(), 1);
    assert_eq!(server.closed[0].error().cloned(), closed_with(3, b"bye"));
    assert_eq!(server.dropped_count, 0);
}

#[test]
fn our_peers_complete_a_handshake_and_close() {
    our_peers_complete_a_handshake_and_close_with(AddressValidation::Never);
}

#[test]
fn our_peers_complete_a_handshake_and_close_after_a_retry() {
    our_peers_complete_a_handshake_and_close_with(AddressValidation::Always);
}

#[test]
fn each_flight_waits_for_the_one_before_over_a_delayed_link() {
    let delay = Duration::from_millis(25);
    let outcome = run(
        1,
        Pairing::Ours(AddressValidation::Never),
        LinkConfiguration::delayed(delay),
    );
    assert!(
        outcome.client.starts_with("Established confirmed true"),
        "{}",
        outcome.client
    );
    // The client's first flight at once, the server's when it arrives, and the client's second when that arrives, each delivered a delay later.
    let first_sent = |from| {
        outcome
            .trace
            .iter()
            .find(|record| record.from == from)
            .unwrap()
    };
    assert_eq!(first_sent(1).time, Duration::ZERO);
    assert_eq!(first_sent(0).time, delay);
    let second_flight = outcome
        .trace
        .iter()
        .filter(|record| record.from == 1)
        .find(|record| record.time > Duration::ZERO)
        .unwrap();
    assert_eq!(second_flight.time, delay * 2);
    assert!(
        outcome
            .trace
            .iter()
            .all(|record| record.fate == Some(Fate::Delivered(record.time + delay, None)))
    );
}

/// Gives client `index`'s links to the server and back a delay of its own, so that the server's connections fall due at different times, and duplicates half the datagrams.
fn stagger(simulation: &mut Simulation, client_count: usize) {
    for index in 1..=client_count {
        let configuration = LinkConfiguration {
            duplication_per_million: MILLION / 2,
            ..LinkConfiguration::delayed(Duration::from_millis(5) * index as u32)
        };
        simulation.network.set_link(0, index, configuration);
        simulation.network.set_link(index, 0, configuration);
    }
}

#[test]
fn clients_share_a_server_whose_datagrams_are_duplicated() {
    let (mut simulation, credentials, mut random) = simulation(2, 3, LinkConfiguration::IDEAL);
    stagger(&mut simulation, 3);
    let mut clients: Vec<_> = (0..3).map(|_| client(&credentials, &mut random)).collect();
    let mut server = server(&credentials, &mut random, AddressValidation::Always);
    let [first, second, third] = &mut clients[..] else {
        unreachable!("three clients")
    };
    finish(&mut simulation, &mut [&mut server, first, second, third]);
    for client in &clients {
        assert_eq!(client.connection.state(), State::Established);
        assert!(client.connection.is_handshake_confirmed());
    }
    assert_eq!(server.endpoint.connection_count(), 3);
    assert!(
        server
            .connections()
            .all(|connection| connection.state() == State::Established)
    );
    let duplicated = simulation
        .network
        .trace()
        .iter()
        .filter(|record| matches!(record.fate, Some(Fate::Delivered(_, Some(_)))))
        .count();
    assert!(duplicated > 0);
}

#[test]
fn clients_share_a_quinn_server_whose_datagrams_are_duplicated() {
    let (mut simulation, credentials, mut random) = simulation(2, 2, LinkConfiguration::IDEAL);
    stagger(&mut simulation, 2);
    let mut first = client(&credentials, &mut random);
    let mut second = client(&credentials, &mut random);
    let mut server = quinn_server(&credentials, &mut random, true);
    simulation
        .run(&mut [&mut server, &mut first, &mut second], HANDSHAKE)
        .unwrap();
    for client in [&first, &second] {
        assert_eq!(client.connection.state(), State::Established);
        assert!(client.connection.is_handshake_confirmed());
    }
    assert_eq!(server.connections.len(), 2);
    assert!(
        server
            .connections
            .iter()
            .all(|connection| connection.is_connected())
    );
    // Each end takes the smaller idle timeout, quinn's 30 seconds, since ours advertise none, and each connection's falls due on its own: the second client's links are slower, so its connection went idle later.
    let mut limit = Duration::from_secs(29);
    while server.drained.is_empty() {
        limit += Duration::from_millis(1);
        assert!(limit < LIMIT);
        simulation
            .run(&mut [&mut server, &mut first, &mut second], limit)
            .unwrap();
    }
    // The first to time out drained at once; the other has not yet.
    assert!(matches!(
        server.drained[0].lost(),
        Some(quinn_proto::ConnectionError::TimedOut)
    ));
    assert_eq!(server.connections.len(), 1);
    assert!(server.connections[0].lost().is_none());
    finish(&mut simulation, &mut [&mut server, &mut first, &mut second]);
    for client in [&first, &second] {
        assert_eq!(
            client.connection.error(),
            Some(&ConnectionError::IdleTimeout)
        );
    }
    assert!(server.connections.is_empty());
    for connection in &server.drained {
        assert!(matches!(
            connection.lost(),
            Some(quinn_proto::ConnectionError::TimedOut)
        ));
    }
}

#[test]
fn a_server_gives_a_new_connection_the_place_of_one_that_closed() {
    let (mut simulation, credentials, mut random) = simulation(6, 2, LinkConfiguration::IDEAL);
    let mut first = client(&credentials, &mut random);
    let mut server = server(&credentials, &mut random, AddressValidation::Never);
    let time = finish(&mut simulation, &mut [&mut server, &mut first]);
    first.connection.close(VarInt::from_u32(0), b"", time);
    let time = finish(&mut simulation, &mut [&mut server, &mut first]);
    assert_eq!(server.closed.len(), 1);
    let mut second = Client::new(
        credentials.connector(),
        SERVER,
        Version::V1,
        &TransportParameters::default(),
        &mut random,
        time,
    )
    .unwrap();
    finish(&mut simulation, &mut [&mut server, &mut first, &mut second]);
    assert_eq!(second.connection.state(), State::Established);
    assert_eq!(server.endpoint.connection_count(), 1);
    assert_eq!(server.connections().count(), 1);
}

fn our_client_completes_a_handshake_with_quinn_and_closes_with(retry: bool) {
    let (mut simulation, credentials, mut random) =
        simulation(3, 1, LinkConfiguration::delayed(Duration::from_millis(10)));
    let observed = FirstOctets::default();
    simulation
        .network
        .set_interference(Box::new(observed.clone()));
    let mut client = client(&credentials, &mut random);
    let mut server = quinn_server(&credentials, &mut random, retry);
    let time = simulation
        .run(&mut [&mut server, &mut client], HANDSHAKE)
        .unwrap();
    assert_eq!(client.connection.state(), State::Established);
    assert!(client.connection.is_handshake_confirmed());
    assert_eq!(server.connections.len(), 1);
    assert!(server.connections[0].is_connected());
    assert!(!server.connections[0].connection.is_handshaking());
    assert!(server.connections[0].lost().is_none());
    let retries = observed
        .0
        .borrow()
        .iter()
        .filter(|(from, first)| *from == 0 && is_retry(*first))
        .count();
    assert_eq!(retries > 0, retry);

    client.connection.close(VarInt::from_u32(3), b"bye", time);
    simulation
        .run(&mut [&mut server, &mut client], time + HANDSHAKE)
        .unwrap();
    assert_eq!(client.connection.state(), State::Closed);
    let quinn = server.every_connection().next().unwrap();
    let Some(quinn_proto::ConnectionError::ApplicationClosed(close)) = quinn.lost() else {
        panic!("{:?}", quinn.lost());
    };
    assert_eq!(
        (close.error_code.into_inner(), &close.reason[..]),
        (3, &b"bye"[..])
    );
}

#[test]
fn our_client_completes_a_handshake_with_quinn_and_closes() {
    our_client_completes_a_handshake_with_quinn_and_closes_with(false);
}

#[test]
fn our_client_completes_a_handshake_with_quinn_and_closes_after_its_retry() {
    our_client_completes_a_handshake_with_quinn_and_closes_with(true);
}

#[test]
fn a_quinn_server_accepts_a_connection_after_one_drained() {
    let (mut simulation, credentials, mut random) =
        simulation(9, 2, LinkConfiguration::delayed(Duration::from_millis(10)));
    let mut first = client(&credentials, &mut random);
    let mut server = quinn_server(&credentials, &mut random, false);
    let time = simulation
        .run(&mut [&mut server, &mut first], HANDSHAKE)
        .unwrap();
    first.connection.close(VarInt::from_u32(0), b"", time);
    let time = simulation
        .run(&mut [&mut server, &mut first], time + HANDSHAKE)
        .unwrap();
    assert_eq!(server.drained.len(), 1);
    assert!(server.connections.is_empty());
    // quinn gives the second connection the first's handle, which now routes to it alone.
    let mut second = Client::new(
        credentials.connector(),
        SERVER,
        Version::V1,
        &TransportParameters::default(),
        &mut random,
        time,
    )
    .unwrap();
    simulation
        .run(
            &mut [&mut server, &mut first, &mut second],
            time + HANDSHAKE,
        )
        .unwrap();
    assert_eq!(second.connection.state(), State::Established);
    assert!(second.connection.is_handshake_confirmed());
    assert_eq!(server.connections.len(), 1);
    assert!(server.connections[0].is_connected());
    let every: Vec<_> = server.every_connection().collect();
    assert_eq!(every.len(), 2);
    assert!(every[0].lost().is_some() && every[1].lost().is_none());
}

#[test]
fn quinn_completes_a_handshake_with_our_server_and_closes() {
    let (mut simulation, credentials, mut random) =
        simulation(4, 1, LinkConfiguration::delayed(Duration::from_millis(10)));
    let mut client = quinn_client(&credentials, &mut random);
    let mut server = server(&credentials, &mut random, AddressValidation::Always);
    let time = simulation
        .run(&mut [&mut server, &mut client], HANDSHAKE)
        .unwrap();
    assert!(client.connections[0].is_connected());
    assert!(client.connections[0].lost().is_none());
    let accepted: Vec<_> = server.connections().collect();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].state(), State::Established);
    assert!(accepted[0].is_handshake_confirmed());

    let now = client.instant(time);
    client.connections[0].connection.close(
        now,
        quinn_proto::VarInt::from_u32(5),
        bytes::Bytes::from_static(b"done"),
    );
    finish(&mut simulation, &mut [&mut server, &mut client]);
    assert_eq!(server.endpoint.connection_count(), 0);
    assert_eq!(server.closed.len(), 1);
    assert_eq!(server.closed[0].error().cloned(), closed_with(5, b"done"));
}

/// Flips the last octet of every datagram node 1 sends, its last packet's authentication tag's.
struct Corrupt;

impl Interference for Corrupt {
    fn interfere(&mut self, from: usize, _: SocketAddr, datagram: &mut Vec<u8>) -> bool {
        if from == 1 {
            *datagram.last_mut().unwrap() ^= 1;
        }
        true
    }
}

#[test]
fn quinn_accepts_nothing_from_initial_packets_that_fail_authentication() {
    let (mut simulation, credentials, mut random) = simulation(5, 1, LinkConfiguration::IDEAL);
    simulation.network.set_interference(Box::new(Corrupt));
    let mut client = client(&credentials, &mut random);
    let mut server = quinn_server(&credentials, &mut random, false);
    finish(&mut simulation, &mut [&mut server, &mut client]);
    assert_eq!(server.every_connection().count(), 0);
    // The client hears nothing, and gives up waiting.
    assert_eq!(client.connection.state(), State::Closed);
    assert_eq!(
        client.connection.error(),
        Some(&ConnectionError::IdleTimeout)
    );
}

#[test]
fn our_server_gives_up_on_initial_packets_that_fail_authentication() {
    let (mut simulation, credentials, mut random) = simulation(5, 1, LinkConfiguration::IDEAL);
    simulation.network.set_interference(Box::new(Corrupt));
    let mut client = client(&credentials, &mut random);
    let mut server = server(&credentials, &mut random, AddressValidation::Never);
    finish(&mut simulation, &mut [&mut server, &mut client]);
    assert_eq!(
        client.connection.error(),
        Some(&ConnectionError::IdleTimeout)
    );
    assert_eq!(server.endpoint.connection_count(), 0);
    assert!(
        server
            .closed
            .iter()
            .all(|connection| connection.error() == Some(&ConnectionError::IdleTimeout))
    );
}

#[test]
fn a_server_sends_its_answers_in_the_order_it_wrote_them() {
    let (mut simulation, credentials, mut random) = simulation(7, 2, LinkConfiguration::IDEAL);
    let mut first = client(&credentials, &mut random);
    let mut second = client(&credentials, &mut random);
    let mut server = server(&credentials, &mut random, AddressValidation::Always);
    finish(&mut simulation, &mut [&mut server, &mut first, &mut second]);
    // Both clients' first flights, of two datagrams each, arrive at once, and each datagram is answered with a Retry.
    let answered: Vec<SocketAddr> = simulation
        .network
        .trace()
        .iter()
        .filter(|record| record.from == 0)
        .map(|record| record.to)
        .take(4)
        .collect();
    assert_eq!(
        answered,
        [
            client_address(0),
            client_address(0),
            client_address(1),
            client_address(1)
        ]
    );
}

#[test]
fn a_server_takes_its_connections_datagrams_in_turn() {
    for quinn in [false, true] {
        let (mut simulation, credentials, mut random) = simulation(7, 2, LinkConfiguration::IDEAL);
        let mut first = client(&credentials, &mut random);
        let mut second = client(&credentials, &mut random);
        let mut ours = server(&credentials, &mut random, AddressValidation::Never);
        let mut theirs = quinn_server(&credentials, &mut random, false);
        let server: &mut dyn base_quic_simulator::Node =
            if quinn { &mut theirs } else { &mut ours };
        simulation
            .run(&mut [server, &mut first, &mut second], HANDSHAKE)
            .unwrap();
        // Both clients' first flights arrive at once, so the server's first answers alternate between them.
        let answered: Vec<SocketAddr> = simulation
            .network
            .trace()
            .iter()
            .filter(|record| record.from == 0)
            .map(|record| record.to)
            .take(4)
            .collect();
        assert_eq!(
            answered,
            [
                client_address(0),
                client_address(1),
                client_address(0),
                client_address(1)
            ],
            "quinn: {quinn}"
        );
    }
}

#[test]
fn a_servers_connections_time_out_each_on_their_own() {
    let (mut simulation, credentials, mut random) = simulation(8, 2, LinkConfiguration::IDEAL);
    stagger(&mut simulation, 2);
    let mut first = client(&credentials, &mut random);
    let mut second = client(&credentials, &mut random);
    let parameters = TransportParameters {
        max_idle_timeout: 1000,
        ..TransportParameters::default()
    };
    let mut server = Server::new(
        credentials.acceptor(),
        parameters,
        AddressValidation::Never,
        random.fork(),
    )
    .unwrap();
    let mut limit = Duration::from_millis(500);
    simulation
        .run(&mut [&mut server, &mut first, &mut second], limit)
        .unwrap();
    assert_eq!(server.endpoint.connection_count(), 2);
    // The second client's links are slower, so its connection went idle later, and times out later.
    while server.closed.is_empty() {
        limit += Duration::from_millis(1);
        assert!(limit < LIMIT);
        simulation
            .run(&mut [&mut server, &mut first, &mut second], limit)
            .unwrap();
    }
    assert_eq!(server.endpoint.connection_count(), 1);
    assert_eq!(
        server.closed[0].error(),
        Some(&ConnectionError::IdleTimeout)
    );
    finish(&mut simulation, &mut [&mut server, &mut first, &mut second]);
    assert_eq!(server.closed.len(), 2);
}
