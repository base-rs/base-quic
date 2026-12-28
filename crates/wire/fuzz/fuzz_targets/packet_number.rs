// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Recovers arbitrary truncated packet numbers, checking that the result keeps the truncated bits and is the candidate nearest the expected number, and that what a sender truncates decodes back.

#![no_main]

use base_quic_wire::{PacketNumber, PacketNumberError};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u32, u8, Option<u64>, u64)| {
    let (truncated, size, largest, sent) = input;
    let size = usize::from(size % 6);
    let largest = largest.and_then(|value| PacketNumber::new(value >> 2));
    match PacketNumber::decode(truncated, size, largest) {
        Ok(number) => {
            let bits = 8 * size as u32;
            assert_eq!(number.value() & ((1 << bits) - 1), u64::from(truncated));
            let expected = largest.map_or(0, |largest| largest.value() + 1);
            // Every other number with these bits is at least as far from the expected one, except past either end of the space.
            let window = 1u64 << bits;
            let distance = number.value().abs_diff(expected);
            for other in [
                number.value().checked_sub(window),
                number.value().checked_add(window),
            ]
            .into_iter()
            .flatten()
            .filter(|&other| other <= PacketNumber::MAX.value())
            {
                assert!(
                    other.abs_diff(expected) >= distance,
                    "{other:#x} is nearer {expected:#x} than {:#x}",
                    number.value()
                );
            }
        }
        Err(PacketNumberError) => {
            assert!(
                !(1..=4).contains(&size)
                    || u64::from(truncated) >> (8 * size) != 0
                    || largest
                        .is_some_and(|largest| largest.value() + (1 << (8 * size))
                            > PacketNumber::MAX.value())
            );
        }
    }
    // A sender's truncation of a number after the largest acknowledged decodes back at a receiver that saw that one or any after.
    if let Some(largest) = largest {
        let Some(sent) = PacketNumber::new(largest.value() + 1 + sent % (1 << 30)) else {
            return;
        };
        let size = sent.encoded_size(Some(largest));
        let mut output = [0u8; 4];
        sent.encode(size, &mut output).unwrap();
        let truncated = output[..size]
            .iter()
            .fold(0u32, |value, &byte| value << 8 | u32::from(byte));
        let received = largest.value() + (sent.value() - largest.value() - 1) / 2;
        assert_eq!(
            PacketNumber::decode(truncated, size, PacketNumber::new(received)),
            Ok(sent)
        );
    }
});
