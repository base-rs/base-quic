// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! What the peers refuse: configurations, versions, and datagrams too short to open a connection.

mod support;

use base_quic::connection::{ConnectionError, DATAGRAM_SIZE};
use base_quic::endpoint::AddressValidation;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::{ConnectionId, Version};
use base_quic_simulator::{Client, Interference, LinkConfiguration, Random, Server, Simulation};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use support::*;

#[test]
fn a_client_refuses_a_servers_parameters() {
    let (_, credentials, mut random) = simulation(1, 1, LinkConfiguration::IDEAL);
    let parameters = TransportParameters {
        original_destination_connection_id: ConnectionId::new(&[1; 8]),
        ..TransportParameters::default()
    };
    let refused = Client::new(
        credentials.connector(),
        SERVER,
        Version::V1,
        &parameters,
        &mut random,
        Duration::ZERO,
    );
    assert_eq!(
        refused.err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
}

#[test]
fn a_server_refuses_parameters_its_connections_would() {
    let (_, credentials, _) = simulation(1, 1, LinkConfiguration::IDEAL);
    let parameters = TransportParameters {
        max_datagram_frame_size: Some(1200),
        ..TransportParameters::default()
    };
    let refused = Server::new(
        credentials.acceptor(),
        parameters,
        AddressValidation::Never,
        Random::new(2),
    );
    assert_eq!(
        refused.err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
}

#[test]
fn quinn_refuses_to_connect_to_port_zero() {
    let (_, credentials, mut random) = simulation(1, 1, LinkConfiguration::IDEAL);
    let mut quinn = quinn_server(&credentials, &mut random, false);
    let refused = quinn.connect(
        credentials.quinn_client(),
        SocketAddr::from(([10, 0, 0, 1], 0)),
        Duration::ZERO,
    );
    assert!(matches!(
        refused,
        Err(quinn_proto::ConnectError::InvalidRemoteAddress(_))
    ));
    assert_eq!(quinn.every_connection().count(), 0);
}

#[test]
fn quinn_answers_a_client_of_version_2_with_version_negotiation() {
    let (mut simulation, credentials, mut random) = simulation(1, 1, LinkConfiguration::IDEAL);
    let mut client = Client::new(
        credentials.connector(),
        SERVER,
        Version::V2,
        &TransportParameters::default(),
        &mut random,
        Duration::ZERO,
    )
    .unwrap();
    let mut server = quinn_server(&credentials, &mut random, false);
    finish(&mut simulation, &mut [&mut server, &mut client]);
    assert_eq!(
        client.connection.error(),
        Some(&ConnectionError::VersionNegotiation)
    );
    assert_eq!(server.every_connection().count(), 0);
}

/// Cuts every datagram node 1 sends to one octet short of the size that may carry a client's Initial packet.
struct Truncate;

impl Interference for Truncate {
    fn interfere(&mut self, from: usize, _: SocketAddr, datagram: &mut Vec<u8>) -> bool {
        if from == 1 {
            datagram.truncate(DATAGRAM_SIZE - 1);
        }
        true
    }
}

fn truncated() -> (Simulation, Client, Random, base_quic_simulator::Credentials) {
    let (mut simulation, credentials, mut random) = simulation(1, 1, LinkConfiguration::IDEAL);
    simulation.network.set_interference(Box::new(Truncate));
    let client = client(&credentials, &mut random);
    (simulation, client, random, credentials)
}

#[test]
fn servers_drop_initial_packets_in_datagrams_too_short_to_open_a_connection() {
    let (mut simulation, mut client, mut random, credentials) = truncated();
    let mut server = server(&credentials, &mut random, AddressValidation::Never);
    finish(&mut simulation, &mut [&mut server, &mut client]);
    assert!(server.dropped_count > 0);
    assert_eq!(server.endpoint.connection_count(), 0);
    assert!(server.closed.is_empty());
    assert_eq!(
        client.connection.error(),
        Some(&ConnectionError::IdleTimeout)
    );

    let (mut simulation, mut client, mut random, credentials) = truncated();
    let mut server = quinn_server(&credentials, &mut random, false);
    finish(&mut simulation, &mut [&mut server, &mut client]);
    assert_eq!(server.every_connection().count(), 0);
    assert_eq!(
        client.connection.error(),
        Some(&ConnectionError::IdleTimeout)
    );
}
