// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times a server parsing a client's first Initial packet and issuing a Retry, as under a flood of spoofed Initial packets, the same with the operating system's random source, issuing a Retry alone, and checking the token a client returns, and a client verifying the Retry, through [`base_quic::retry`], and the same AEAD and Retry tag calls of the default provider made directly, so that the difference is what the module adds: encoding the header, the token's fields and associated data, the copies and the checks.
//!
//! Run with `cargo bench -p base-quic --bench retry -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per operation. Keep iterations under 2²³, AES-128-GCM's confidentiality limit, after which the server's token key changes.

use base_endpoint::tls::{Acceptor, Configuration, Connector, Identity, Verification};
use base_quic::retry::{RetryTokens, SECRET_SIZE, verify};
use base_quic::tls::{PacketKey, QuicAccept, QuicConnect, Version as TlsVersion};
use base_quic::wire::{
    Header, LongHeader, LongHeaderFields, LongPacket, LongPacketType, RandomSource, SystemRandom,
    Version,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use std::{hint::black_box, time::Instant};

const ORIGINAL: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
const CLIENT: [u8; 8] = [0xc1; 8];
const SOURCE: [u8; 8] = [0x5e; 8];
const TIME: Duration = Duration::from_secs(1_800_000_000);

/// A fast deterministic random source, xorshift64, for measurement only: it predicts token keys, so a server's must be unpredictable. A Retry draws from it only when the key changes.
struct Sequence(u64);

impl RandomSource for Sequence {
    fn fill(&mut self, output: &mut [u8]) {
        for byte in output {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = self.0 as u8;
        }
    }
}

/// A client's Initial packet to `destination` with `token`, filling a 1200-byte datagram, the least a client sends ([RFC 9000 §14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1)).
fn initial(destination: &[u8], token: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 1200];
    let layout = LongHeaderFields {
        version: Version::V1,
        packet_type: LongPacketType::Initial,
        destination,
        source: &CLIENT,
        token,
        packet_number_size: 4,
        fixed_bit: true,
    }
    .encode(&mut bytes)
    .unwrap();
    let length = bytes.len() - layout.packet_number_offset();
    layout.set_length(&mut bytes, length).unwrap();
    bytes
}

fn long_header(bytes: &[u8]) -> LongHeader<'_> {
    let Ok(Header::Long(header)) = Header::parse(bytes, |_| None) else {
        panic!("a long header");
    };
    header
}

/// The nanoseconds each call of `operation` takes, over `iterations` calls; never inlined, so that a profiler can collect within it alone.
#[inline(never)]
fn time(iterations: u64, mut operation: impl FnMut(u64)) -> f64 {
    let start = Instant::now();
    for iteration in 0..iterations {
        operation(black_box(iteration));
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
        .map_or(if benchmarking { 1_000_000 } else { 1000 }, |count| {
            count.parse().unwrap()
        });

    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let (certificate, key) = (generated.cert.pem(), generated.signing_key.serialize_pem());
    let identity = Identity::parse_pem(certificate.as_bytes(), key.as_bytes()).unwrap();
    let acceptor = Acceptor::new(&Configuration::new().with_identity(identity)).unwrap();
    let connector =
        Connector::new(&Configuration::new().with_verification(Verification::None)).unwrap();
    let address = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));
    let mut random = Sequence(1);
    // One server issues Retries, and another checks a token it issued.
    let lifetime = Duration::from_secs(10);
    let mut issuer = RetryTokens::new(acceptor.clone(), &mut random, lifetime).unwrap();
    let mut checker = RetryTokens::new(acceptor.clone(), &mut random, lifetime).unwrap();
    let mut flooded = RetryTokens::new(acceptor.clone(), &mut random, lifetime).unwrap();
    let (mut flood_random, mut flood_output) = (Sequence(2), [0; 256]);

    let datagram = initial(&ORIGINAL, b"");
    let first = long_header(&datagram);
    let mut output = [0; 256];
    let retry = checker
        .retry(&mut random, &first, &SOURCE, address, TIME, &mut output)
        .unwrap()
        .to_vec();
    let Ok(Header::Long(header)) = Header::parse(&retry, |_| None) else {
        panic!("a long header");
    };
    let packet = LongPacket::parse(header).unwrap();
    let token = packet.token().to_vec();
    let next = initial(&SOURCE, &token);
    let next = long_header(&next);

    // The parts, directly: a token key, a token's sealed fields and associated data, and the Retry's pseudo-packet.
    let token_key = acceptor
        .initial_keys(TlsVersion::V1, &[7; SECRET_SIZE])
        .unwrap()
        .local
        .packet;
    let associated_data = [0x5a; 4 + 18 + 8];
    let mut fields = [0x5a; 8 + 8 + 16];
    token_key
        .seal_in_place(0, &associated_data, &mut fields)
        .unwrap();
    let sealed = fields;
    let pseudo_packet = [
        &[ORIGINAL.len() as u8][..],
        &ORIGINAL,
        &retry[..retry.len() - 16],
    ]
    .concat();
    let tag: [u8; 16] = retry[retry.len() - 16..].try_into().unwrap();
    let mut opened = sealed;

    let mut system_flooded = RetryTokens::new(acceptor.clone(), &mut random, lifetime).unwrap();
    let mut system_output = [0; 256];
    let cases: [(&str, &mut dyn FnMut(u64)); 9] = [
        ("parse", &mut |_| {
            let Ok(Header::Long(header)) = Header::parse(black_box(&datagram), |_| None) else {
                panic!("a long header");
            };
            black_box(LongPacket::parse(header).unwrap());
        }),
        ("flood", &mut |_| {
            let Ok(Header::Long(header)) = Header::parse(black_box(&datagram), |_| None) else {
                panic!("a long header");
            };
            let packet = LongPacket::parse(header).unwrap();
            assert!(packet.token().is_empty());
            let retry = flooded
                .retry(
                    &mut flood_random,
                    packet.header(),
                    &SOURCE,
                    address,
                    TIME,
                    &mut flood_output,
                )
                .unwrap();
            black_box(retry);
        }),
        ("flood-system", &mut |_| {
            let Ok(Header::Long(header)) = Header::parse(black_box(&datagram), |_| None) else {
                panic!("a long header");
            };
            let packet = LongPacket::parse(header).unwrap();
            let retry = system_flooded
                .retry(
                    &mut SystemRandom,
                    packet.header(),
                    &SOURCE,
                    address,
                    TIME,
                    &mut system_output,
                )
                .unwrap();
            black_box(retry);
        }),
        ("retry", &mut |_| {
            let retry = issuer
                .retry(&mut random, &first, &SOURCE, address, TIME, &mut output)
                .unwrap();
            black_box(retry);
        }),
        ("retry-parts", &mut |iteration| {
            token_key
                .seal_in_place(iteration, &associated_data, &mut fields)
                .unwrap();
            black_box(&fields);
            let tag = acceptor
                .retry_integrity_tag(TlsVersion::V1, black_box(&pseudo_packet))
                .unwrap();
            black_box(tag);
        }),
        ("validate", &mut |_| {
            let original = checker.validate(&token, &next, address, TIME).unwrap();
            black_box(original);
        }),
        ("validate-parts", &mut |_| {
            opened.copy_from_slice(black_box(&sealed));
            let plaintext = token_key
                .open_in_place(0, &associated_data, &mut opened)
                .unwrap();
            black_box(plaintext);
        }),
        ("verify", &mut |_| {
            assert!(verify(&connector, Version::V1, &ORIGINAL, &packet).unwrap());
        }),
        ("verify-parts", &mut |_| {
            let computed = connector
                .retry_integrity_tag(TlsVersion::V1, black_box(&pseudo_packet))
                .unwrap();
            assert!(computed == tag);
        }),
    ];
    for (name, operation) in cases {
        if arguments.first().is_none_or(|case| case == name) {
            println!("{name}: {:.2} ns", time(iterations, operation));
        }
    }
}
