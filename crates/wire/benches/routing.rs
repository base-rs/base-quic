// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times the work a router does for every packet: parsing the header and reading the server identifier, for each kind of configuration, and a server issuing an identifier.
//!
//! Run with `cargo bench -p base-quic-wire --bench routing -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per operation.

use base_quic_wire::{
    Codepoint, ConnectionIdCodec, ConnectionIdCodecs, ConnectionIdGenerator, Header,
    RoutingConfiguration, ServerId, ServerIdProtection, SystemRandom,
};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

fn codec(
    server_id_size: usize,
    nonce_size: usize,
    protection: ServerIdProtection,
) -> ConnectionIdCodec {
    ConnectionIdCodec::new(RoutingConfiguration {
        codepoint: Codepoint::new(1).unwrap(),
        server_id_size,
        nonce_size,
        server_use_size: 0,
        self_described_size: false,
        protection,
    })
    .unwrap()
}

/// The cases: a name and the server identifier and nonce sizes, encrypted or not.
const CASES: [(&str, usize, usize, bool); 5] = [
    ("clear-text", 3, 5, false),
    ("single-pass", 4, 12, true),
    ("three-pass", 3, 5, true),
    ("four-pass", 8, 5, true),
    ("three-pass-even", 4, 14, true),
];

fn route(
    name: &str,
    server_id_size: usize,
    nonce_size: usize,
    encrypted: bool,
    iterations: u64,
) -> f64 {
    let protection = if encrypted {
        ServerIdProtection::Encrypted([0x5c; 16])
    } else {
        ServerIdProtection::ClearText
    };
    let codec = codec(server_id_size, nonce_size, protection);
    // Encoded directly: a router reads the identifiers of servers whose nonces may be too short for a generator.
    let server_id = ServerId::new(&[0x11; 15][..server_id_size]).unwrap();
    let identifier = codec
        .encode(&server_id, &[0x3c; 16][..nonce_size], 0x15, &[])
        .unwrap();
    let mut codecs = ConnectionIdCodecs::new();
    codecs.insert(codec);
    // A short-header packet of a typical size.
    let mut packet = vec![0x41u8; 1200];
    packet[1..1 + identifier.len()].copy_from_slice(&identifier);
    let start = Instant::now();
    let mut routed = 0u64;
    for _ in 0..iterations {
        let packet = black_box(&packet[..]);
        let header = Header::parse(packet, |rest| codecs.connection_id_size(rest)).unwrap();
        if let Some(server_id) = codecs.route(&header) {
            routed += u64::from(black_box(server_id).as_bytes()[0]);
        }
    }
    assert_eq!(routed, iterations * 0x11, "{name}");
    start.elapsed().as_nanos() as f64 / iterations as f64
}

/// A generator's start, and a time at which it issues: after its first tick begins, when its nonces carry one.
const START: Duration = ConnectionIdGenerator::EPOCH
    .checked_add(Duration::from_secs(1000))
    .unwrap();
const ISSUED: Duration = START.checked_add(Duration::from_secs(1)).unwrap();

/// Issuing under the default configuration, whose nonces carry a tick, or under 3 + 6 bytes or in clear text, whose nonces do not.
const ISSUE_CASES: [(&str, usize, bool); 3] = [
    ("issue", 8, true),
    ("issue-without-tick", 6, true),
    ("issue-clear-text", 8, false),
];

fn issue(nonce_size: usize, encrypted: bool, iterations: u64) -> f64 {
    let protection = if encrypted {
        ServerIdProtection::Encrypted([0x5c; 16])
    } else {
        ServerIdProtection::ClearText
    };
    let codec = codec(3, nonce_size, protection);
    let mut generator = ConnectionIdGenerator::new(
        codec,
        ServerId::new(&[1, 2, 3]).unwrap(),
        START,
        &mut SystemRandom,
    )
    .unwrap();
    // A fixed source, so that the system call is not what is measured.
    struct Fixed;
    impl base_quic_wire::RandomSource for Fixed {
        fn fill(&mut self, output: &mut [u8]) {
            output.fill(0x33);
        }
    }
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(generator.issue(&[], black_box(ISSUED), &mut Fixed).unwrap());
    }
    start.elapsed().as_nanos() as f64 / iterations as f64
}

fn main() {
    // `cargo bench` passes `--bench`; `cargo test --all-targets` runs this too, briefly, without it.
    let benchmarking = std::env::args().any(|argument| argument == "--bench");
    let arguments: Vec<String> = std::env::args()
        .skip(1)
        .filter(|argument| argument != "--bench")
        .collect();
    let iterations = arguments
        .get(1)
        .map_or(if benchmarking { 10_000_000 } else { 1000 }, |count| {
            count.parse().unwrap()
        });
    for &(name, server_id_size, nonce_size, encrypted) in &CASES {
        if arguments.first().is_none_or(|case| case == name) {
            println!(
                "route {name}: {:.2} ns",
                route(name, server_id_size, nonce_size, encrypted, iterations)
            );
        }
    }
    for &(name, nonce_size, encrypted) in &ISSUE_CASES {
        if arguments.first().is_none_or(|case| case == name) {
            println!("{name}: {:.2} ns", issue(nonce_size, encrypted, iterations));
        }
    }
}
