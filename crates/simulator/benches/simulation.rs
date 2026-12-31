// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times what the simulation adds to the peers it runs: the network's cost per datagram, and a handshake between base-quic's client and server run through a [`Simulation`] against the same nodes passing their datagrams to each other directly.
//!
//! Run with `cargo bench -p base-quic-simulator --bench simulation -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per datagram or handshake.

use base_quic::connection::DATAGRAM_SIZE;
use base_quic::endpoint::AddressValidation;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::Version;
use base_quic_simulator::{
    Client, Credentials, LinkConfiguration, MILLION, Network, Node, Random, Server, Simulation,
};
use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

const SERVER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443);
const CLIENT: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 1, 0)), 50_000);

/// Links that draw every chance and queue at a bottleneck, which a datagram a millisecond never fills.
const IMPAIRED: LinkConfiguration = LinkConfiguration {
    delay: Duration::from_millis(10),
    jitter: Duration::from_millis(3),
    loss_per_million: MILLION / 30,
    duplication_per_million: MILLION / 30,
    reordering_per_million: MILLION / 20,
    reordering_delay: Duration::from_millis(7),
    rate: NonZeroU64::new(10_000_000),
    queue_size_limit: 64_000,
};

/// The nanoseconds each call of `operation` takes, over `iterations` calls; never inlined, so that a profiler can collect within it alone.
#[inline(never)]
fn time(iterations: u64, mut operation: impl FnMut(u64)) -> f64 {
    let start = Instant::now();
    for iteration in 0..iterations {
        operation(black_box(iteration));
    }
    start.elapsed().as_nanos() as f64 / iterations as f64
}

/// A client and a server of base-quic's, starting a handshake at time zero.
fn peers(credentials: &Credentials, random: &mut Random) -> (Server, Client) {
    let client = Client::new(
        credentials.connector(),
        SERVER,
        Version::V1,
        &TransportParameters::default(),
        random,
        Duration::ZERO,
    )
    .unwrap();
    let server = Server::new(
        credentials.acceptor(),
        TransportParameters::default(),
        AddressValidation::Never,
        random.fork(),
    )
    .unwrap();
    (server, client)
}

/// Completes a handshake by passing each node's datagrams to the other as they are sent, at time zero.
fn handshake_directly(server: &mut Server, client: &mut Client, output: &mut [u8; DATAGRAM_SIZE]) {
    loop {
        let mut sent = false;
        while let Some((_, size)) = client.send(output, Duration::ZERO) {
            server.receive(CLIENT, &mut output[..size], Duration::ZERO);
            sent = true;
        }
        while let Some((_, size)) = server.send(output, Duration::ZERO) {
            client.receive(SERVER, &mut output[..size], Duration::ZERO);
            sent = true;
        }
        if !sent {
            return;
        }
    }
}

fn main() {
    // `cargo bench` passes `--bench`; `cargo test --all-targets` runs this too, briefly, without it.
    let benchmarking = std::env::args().any(|argument| argument == "--bench");
    let arguments: Vec<String> = std::env::args()
        .skip(1)
        .filter(|argument| argument != "--bench")
        .collect();
    let iterations = |benchmark: u64, test: u64| -> u64 {
        arguments
            .get(1)
            .map_or(if benchmarking { benchmark } else { test }, |count| {
                count.parse().unwrap()
            })
    };
    let selected = |name: &str| arguments.first().is_none_or(|case| case == name);

    if selected("network") {
        let mut network = Network::new(&[SERVER, CLIENT], IMPAIRED, 1);
        let datagram = [0; DATAGRAM_SIZE];
        let mut delivered = 0_u64;
        let per_datagram = time(iterations(1_000_000, 1000), |iteration| {
            let now = Duration::from_millis(iteration);
            network.send(1, SERVER, &datagram, now);
            while network.deliver(now, |to, _, datagram| {
                delivered += (to + datagram.len()) as u64;
            }) {}
        });
        black_box(delivered);
        println!("network: {per_datagram:.1} ns a datagram sent and delivered");
    }

    let mut random = Random::new(1);
    let credentials = Credentials::new(&mut random);
    if selected("handshake") {
        let per_handshake = time(iterations(2000, 2), |_| {
            let (mut server, mut client) = peers(&credentials, &mut random);
            let mut simulation = Simulation::new(Network::new(
                &[SERVER, CLIENT],
                LinkConfiguration::IDEAL,
                random.next_u64(),
            ));
            simulation
                .run(&mut [&mut server, &mut client], Duration::from_secs(1))
                .unwrap();
            assert!(client.connection.is_handshake_confirmed());
        });
        println!("handshake: {per_handshake:.0} ns a handshake through the simulation");
    }
    if selected("handshake-direct") {
        let mut output = Box::new([0; DATAGRAM_SIZE]);
        let per_handshake = time(iterations(2000, 2), |_| {
            let (mut server, mut client) = peers(&credentials, &mut random);
            handshake_directly(&mut server, &mut client, &mut output);
            assert!(client.connection.is_handshake_confirmed());
        });
        println!("handshake-direct: {per_handshake:.0} ns a handshake between the nodes directly");
    }
}
