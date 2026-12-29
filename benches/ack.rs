// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times a receiver recording packets in one packet number space through [`base_quic::ack`]: checking each for a duplicate and recording it, and writing and sending an ACK frame after every second packet, as a receiver acknowledging at the rate RFC 9000 §13.2.2 suggests does; for packets in order, with one pair in 32 swapped, and with every other packet missing, which keeps every range in use, so that each packet forgets the lowest. Writing an ACK frame of one range and of every range is timed alone, and against [`AckFrame::encode`] called directly with the same ranges, so that the difference is what the module adds.
//!
//! Run with `cargo bench -p base-quic --bench ack -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per operation.

use base_quic::ack::{RANGE_COUNT_LIMIT, ReceivedPackets};
use base_quic::frame::AckFrame;
use base_quic::wire::PacketNumber;
use std::hint::black_box;
use std::time::{Duration, Instant};

/// The nanoseconds each call of `operation` takes, over `iterations` calls; never inlined, so that a profiler can collect within it alone.
#[inline(never)]
fn time(iterations: u64, mut operation: impl FnMut(u64)) -> f64 {
    let start = Instant::now();
    for iteration in 0..iterations {
        operation(black_box(iteration));
    }
    start.elapsed().as_nanos() as f64 / iterations as f64
}

/// Receives the packet numbered `value` at a time that follows the iteration, writing and sending an ACK frame after every second.
#[inline(always)]
fn receive(packets: &mut ReceivedPackets, output: &mut [u8], iteration: u64, value: u64) {
    let number = PacketNumber::new(value).unwrap();
    let time = Duration::from_micros(iteration);
    if !packets.is_duplicate(number) {
        packets.insert(number, true, time);
    }
    if iteration % 2 == 1 {
        let encoding = packets.encode_ack(output, time, 3).unwrap();
        packets.on_ack_sent(black_box(encoding).range_count);
    }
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

    let mut outputs = [[0; 1200]; 7];
    let [o0, o1, o2, o3, o4, o5, o6] = &mut outputs;
    let mut in_order = ReceivedPackets::new();
    let mut reordered = ReceivedPackets::new();
    let mut gaps = ReceivedPackets::new();
    // Every range in use, and one range.
    let mut full = ReceivedPackets::new();
    let limit = RANGE_COUNT_LIMIT as u64;
    for value in 0..limit {
        full.insert(PacketNumber::new(2 * value).unwrap(), true, Duration::ZERO);
    }
    let full_ranges: Vec<_> = (0..limit)
        .rev()
        .map(|value| 2 * value..=2 * value)
        .collect();
    let mut one = ReceivedPackets::new();
    for value in 0..limit {
        one.insert(PacketNumber::new(value).unwrap(), true, Duration::ZERO);
    }
    let time_now = Duration::from_millis(1);

    let cases: [(&str, &mut dyn FnMut(u64)); 7] = [
        ("in-order", &mut |iteration| {
            receive(&mut in_order, &mut o0[..], iteration, iteration);
        }),
        ("reordered", &mut |iteration| {
            let value = match iteration % 32 {
                30 => iteration + 1,
                31 => iteration - 1,
                _ => iteration,
            };
            receive(&mut reordered, &mut o1[..], iteration, value);
        }),
        ("gaps", &mut |iteration| {
            receive(&mut gaps, &mut o2[..], iteration, 2 * iteration);
        }),
        ("encode-one", &mut |_| {
            black_box(one.encode_ack(black_box(&mut o3[..]), time_now, 3).unwrap());
        }),
        ("encode-one-parts", &mut |_| {
            let ranges = core::iter::once(0..=limit - 1);
            black_box(AckFrame::encode(black_box(&mut o4[..]), 125, ranges, None).unwrap());
        }),
        ("encode-full", &mut |_| {
            black_box(
                full.encode_ack(black_box(&mut o5[..]), time_now, 3)
                    .unwrap(),
            );
        }),
        ("encode-full-parts", &mut |_| {
            let ranges = black_box(&full_ranges).iter().cloned();
            black_box(AckFrame::encode(black_box(&mut o6[..]), 125, ranges, None).unwrap());
        }),
    ];
    for (name, operation) in cases {
        if arguments.first().is_none_or(|case| case == name) {
            println!("{name}: {:.2} ns", time(iterations, operation));
        }
    }
}
