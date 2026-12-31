// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! What the simulation tests share: the pairings of peers, made from a seed, and what to observe of them.

#![allow(dead_code)]

use base_quic::connection::{ConnectionError, State};
use base_quic::endpoint::AddressValidation;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::{Header, Version};
use base_quic_simulator::{
    BaseConnection, Client, Credentials, Interference, LinkConfiguration, Network, Node, Quinn,
    Random, Record, Server, Simulation,
};
use std::cell::RefCell;
use std::net::{Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

/// Where the server is: node 0.
pub const SERVER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443);

/// Where client `index` is: node `index + 1`.
pub fn client_address(index: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 1, index), 50_000))
}

/// Long enough for every handshake to end, by completing or by the ten seconds a connection waits for its peer before the handshake is confirmed, and for every close to end.
pub const LIMIT: Duration = Duration::from_secs(60);

/// A simulation from `seed`, with a server and `client_count` clients, every link carrying datagrams as `configuration` says, and the seed's credentials and random sequence for the peers.
pub fn simulation(
    seed: u64,
    client_count: u8,
    configuration: LinkConfiguration,
) -> (Simulation, Credentials, Random) {
    let mut random = Random::new(seed);
    let credentials = Credentials::new(&mut random);
    let mut addresses = vec![SERVER];
    addresses.extend((0..client_count).map(client_address));
    let mut network = Network::new(&addresses, configuration, random.next_u64());
    network.record();
    (Simulation::new(network), credentials, random)
}

pub fn client(credentials: &Credentials, random: &mut Random) -> Client {
    Client::new(
        credentials.connector(),
        SERVER,
        Version::V1,
        &TransportParameters::default(),
        random,
        Duration::ZERO,
    )
    .unwrap()
}

pub fn server(
    credentials: &Credentials,
    random: &mut Random,
    validation: AddressValidation,
) -> Server {
    Server::new(
        credentials.acceptor(),
        TransportParameters::default(),
        validation,
        random.fork(),
    )
    .unwrap()
}

/// A quinn server, which answers a client's first Initial packet with a Retry if `retry`.
pub fn quinn_server(credentials: &Credentials, random: &mut Random, retry: bool) -> Quinn {
    let mut quinn = Quinn::new(Some(credentials.quinn_server()), random);
    quinn.retry = retry;
    quinn
}

/// A quinn client connecting to the server at time zero.
pub fn quinn_client(credentials: &Credentials, random: &mut Random) -> Quinn {
    let mut quinn = Quinn::new(None, random);
    quinn
        .connect(credentials.quinn_client(), SERVER, Duration::ZERO)
        .unwrap();
    quinn
}

/// Who runs each end of a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pairing {
    /// base-quic at both ends, with the server's address validation.
    Ours(AddressValidation),
    /// base-quic's client and quinn's server, which sends a Retry if `true`.
    OurClient(bool),
    /// quinn's client and base-quic's server, with its address validation.
    OurServer(AddressValidation),
}

pub const PAIRINGS: [Pairing; 6] = [
    Pairing::Ours(AddressValidation::Never),
    Pairing::Ours(AddressValidation::Always),
    Pairing::OurClient(false),
    Pairing::OurClient(true),
    Pairing::OurServer(AddressValidation::Never),
    Pairing::OurServer(AddressValidation::Always),
];

/// What became of a run: the network's trace, the identifiers of every long header sent, and how each end finished, as text, since quinn's outcomes and ours are of different types.
#[derive(Debug, Eq, PartialEq)]
pub struct Outcome {
    pub trace: Vec<Record>,
    pub identifiers: Vec<Sent>,
    pub end: Duration,
    pub client: String,
    pub server: String,
}

/// How a connection of ours finished.
pub fn finished(connection: &BaseConnection) -> String {
    format!(
        "{:?} confirmed {} {:?}",
        connection.state(),
        connection.is_handshake_confirmed(),
        connection.error()
    )
}

/// How a quinn connection finished.
fn quinn_finished(quinn: &Quinn) -> String {
    let connections: Vec<String> = quinn
        .every_connection()
        .map(|connection| {
            format!(
                "handshaking {} connected {} lost {:?}",
                connection.connection.is_handshaking(),
                connection.is_connected(),
                connection.lost()
            )
        })
        .collect();
    connections.join("; ")
}

/// How a server of ours finished, for its open connections and those it closed.
fn server_finished(server: &Server) -> String {
    let open = server.connections().map(finished);
    let closed = server.closed.iter().map(|connection| finished(connection));
    open.chain(closed).collect::<Vec<_>>().join("; ")
}

/// Runs a connection of `pairing` from `seed` over links of `configuration`, until it ends or [`LIMIT`].
pub fn run(seed: u64, pairing: Pairing, configuration: LinkConfiguration) -> Outcome {
    let (mut simulation, credentials, mut random) = simulation(seed, 1, configuration);
    let identifiers = Identifiers::default();
    simulation
        .network
        .set_interference(Box::new(identifiers.clone()));
    let (end, client, server) = match pairing {
        Pairing::Ours(validation) => {
            let mut client = client(&credentials, &mut random);
            let mut server = server(&credentials, &mut random, validation);
            let end = simulation
                .run(&mut [&mut server, &mut client], LIMIT)
                .unwrap();
            (end, finished(&client.connection), server_finished(&server))
        }
        Pairing::OurClient(retry) => {
            let mut client = client(&credentials, &mut random);
            let mut server = quinn_server(&credentials, &mut random, retry);
            let end = simulation
                .run(&mut [&mut server, &mut client], LIMIT)
                .unwrap();
            (end, finished(&client.connection), quinn_finished(&server))
        }
        Pairing::OurServer(validation) => {
            let mut client = quinn_client(&credentials, &mut random);
            let mut server = server(&credentials, &mut random, validation);
            let end = simulation
                .run(&mut [&mut server, &mut client], LIMIT)
                .unwrap();
            (end, quinn_finished(&client), server_finished(&server))
        }
    };
    Outcome {
        trace: simulation.network.trace().to_vec(),
        identifiers: identifiers.0.take(),
        end,
        client,
        server,
    }
}

/// Whether a connection of ours ended as a handshake may without loss recovery: established and confirmed, or closed when its peer went quiet.
pub fn ended_well(connection: &BaseConnection) -> bool {
    match connection.state() {
        State::Established => connection.is_handshake_confirmed(),
        State::Closed => connection.error() == Some(&ConnectionError::IdleTimeout),
        _ => false,
    }
}

/// The first octet of every datagram sent, with the node that sent it, shared with the test that keeps the other handle.
#[derive(Clone, Default)]
pub struct FirstOctets(pub Rc<RefCell<Vec<(usize, u8)>>>);

impl Interference for FirstOctets {
    fn interfere(&mut self, from: usize, _: SocketAddr, datagram: &mut Vec<u8>) -> bool {
        self.0.borrow_mut().push((from, datagram[0]));
        true
    }
}

/// A long header's node, destination identifier and source identifier.
pub type Sent = (usize, Vec<u8>, Vec<u8>);

/// The destination and source identifiers of the long header that starts every datagram sent, with the node that sent it, shared with the test that keeps the other handle; the identifiers each peer chooses, and so every path a server takes by its destinations, are the seed's.
#[derive(Clone, Default)]
pub struct Identifiers(pub Rc<RefCell<Vec<Sent>>>);

impl Interference for Identifiers {
    fn interfere(&mut self, from: usize, _: SocketAddr, datagram: &mut Vec<u8>) -> bool {
        if let Ok(Header::Long(header)) = Header::parse(datagram, |_| None) {
            let identifiers = (
                from,
                header.destination().to_vec(),
                header.source().to_vec(),
            );
            self.0.borrow_mut().push(identifiers);
        }
        true
    }
}

/// Whether a first octet is a Retry's, in version 1.
pub fn is_retry(first: u8) -> bool {
    first & 0x80 != 0 && (first >> 4) & 0b11 == 0b11
}

/// Runs `nodes` until they finish, as [`LIMIT`] allows, after the simulation's time.
pub fn finish(simulation: &mut Simulation, nodes: &mut [&mut dyn Node]) -> Duration {
    let limit = simulation.time() + LIMIT;
    simulation.run(nodes, limit).unwrap()
}
