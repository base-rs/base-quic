// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times protecting and unprotecting a full-size Initial packet with the default provider's keys, through [`base_quic::protection`] and through the same steps written directly against the keys, so that the difference is what the module adds.
//!
//! Run with `cargo bench -p base-quic --bench protection -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per operation. Opening cases copy the sealed packet into place before each open, as the `copy` case does alone.

use base_endpoint::tls::{Configuration, Connector, Verification};
use base_quic::protection::{TAG_SIZE, open, remove_header_protection, seal};
use base_quic::tls::{
    DirectionalKeys, HeaderKey, PacketKey, QuicConnect, QuicHeaderKey, QuicPacketKey, Version,
};
use base_quic::wire::PacketNumber;
use std::{hint::black_box, time::Instant};

type Keys = DirectionalKeys<QuicPacketKey, QuicHeaderKey>;

/// Where the packet number starts in RFC 9001 Appendix A.2's client Initial, whose packet number is four bytes.
const OFFSET: usize = 18;

/// A 1200-byte packet with a long header, as a client's first Initial is.
fn packet() -> Vec<u8> {
    let mut packet = vec![0x5a; 1200];
    packet[0] = 0xc3;
    packet
}

/// The steps of [`seal`], written directly against the keys.
fn seal_directly(keys: &Keys, packet_number: u64, packet: &mut [u8]) {
    let size = usize::from(packet[0] & 0x03) + 1;
    let header_size = OFFSET + size;
    packet[OFFSET..header_size].copy_from_slice(&packet_number.to_be_bytes()[8 - size..]);
    let (header, payload) = packet.split_at_mut(header_size);
    keys.packet
        .seal_in_place(packet_number, header, payload)
        .unwrap();
    let mask = keys
        .header
        .mask(packet[OFFSET + 4..OFFSET + 20].try_into().unwrap());
    packet[0] ^= mask[0] & 0x0f;
    for (byte, mask) in packet[OFFSET..header_size].iter_mut().zip(&mask[1..]) {
        *byte ^= mask;
    }
}

/// The steps of [`remove_header_protection`] and [`open`], written directly against the keys.
fn open_directly(keys: &Keys, largest: PacketNumber, packet: &mut [u8]) -> usize {
    let mask = keys
        .header
        .mask(packet[OFFSET + 4..OFFSET + 20].try_into().unwrap());
    packet[0] ^= mask[0] & 0x0f;
    let size = usize::from(packet[0] & 0x03) + 1;
    let mut truncated = 0;
    for (byte, mask) in packet[OFFSET..OFFSET + size].iter_mut().zip(&mask[1..]) {
        *byte ^= mask;
        truncated = truncated << 8 | u32::from(*byte);
    }
    let packet_number = PacketNumber::decode(truncated, size, Some(largest)).unwrap();
    let (header, payload) = packet.split_at_mut(OFFSET + size);
    keys.packet
        .open_in_place(packet_number.value(), header, payload)
        .unwrap()
        .len()
}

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
    let keys = Connector::new(&Configuration::new().with_verification(Verification::None))
        .unwrap()
        .initial_keys(
            Version::V1,
            &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
        )
        .unwrap()
        .local;
    let mut sealed = packet();
    seal(&keys, PacketNumber::new(2).unwrap(), OFFSET, &mut sealed).unwrap();
    let largest = PacketNumber::new(1).unwrap();
    let plaintext = sealed.len() - OFFSET - 4 - TAG_SIZE;
    let (keys, sealed) = (&keys, &sealed);
    let mut buffers: [Vec<u8>; 5] = std::array::from_fn(|_| packet());
    let [
        seal_buffer,
        seal_directly_buffer,
        copy_buffer,
        open_buffer,
        open_directly_buffer,
    ] = &mut buffers;

    // Sealing in place masks the first octet, which states the packet number's size, so each seal starts from the unprotected one.
    let cases: [(&str, &mut dyn FnMut(u64)); 5] = [
        ("seal", &mut |iteration| {
            seal_buffer[0] = 0xc3;
            seal(
                keys,
                PacketNumber::new(iteration).unwrap(),
                OFFSET,
                seal_buffer,
            )
            .unwrap();
        }),
        ("seal-directly", &mut |iteration| {
            seal_directly_buffer[0] = 0xc3;
            seal_directly(keys, iteration, seal_directly_buffer);
        }),
        ("copy", &mut |_| {
            copy_buffer.copy_from_slice(sealed);
            black_box(&mut *copy_buffer);
        }),
        ("open", &mut |_| {
            open_buffer.copy_from_slice(sealed);
            let header =
                remove_header_protection(&keys.header, Some(largest), OFFSET, open_buffer).unwrap();
            assert_eq!(
                open(&keys.packet, header, open_buffer).unwrap().len(),
                plaintext
            );
        }),
        ("open-directly", &mut |_| {
            open_directly_buffer.copy_from_slice(sealed);
            assert_eq!(
                open_directly(keys, largest, open_directly_buffer),
                plaintext
            );
        }),
    ];
    for (name, operation) in cases {
        if arguments.first().is_none_or(|case| case == name) {
            println!("{name}: {:.2} ns", time(iterations, operation));
        }
    }
}
