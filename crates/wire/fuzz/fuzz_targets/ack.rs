// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Records arbitrary packet numbers in a `ReceivedPackets`, and writes ACK frames between them into room of arbitrary sizes, sending some, against a set of every packet number recorded:
//!
//! - A packet recorded is always a duplicate. One not recorded is a duplicate only once the set has needed more ranges than are kept, stays one, and is below every range a later ACK lists.
//! - Each ACK frame reads back and lists the set's highest ranges, exactly while none was forgotten, with the delay since the largest arrived.
//! - An acknowledgment is due exactly while an ack-eliciting packet waits, from the earliest: at once after a reordered packet, a gap above the largest ack-eliciting packet, or a second ack-eliciting packet, and otherwise after the delay; at once whenever these rules say so after a range was forgotten. Sending a frame that lists every packet waiting leaves none waiting, and one that leaves out a packet waiting leaves it waiting while none was forgotten.

#![no_main]

use base_quic::ack::{RANGE_COUNT_LIMIT, ReceivedPackets};
use base_quic::frame::Frame;
use base_quic::wire::PacketNumber;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::time::Duration;

const DELAY: Duration = Duration::from_millis(25);

/// The size of an ACK frame's first range at most, whose values stay below 2^14 and delay below 2^30.
const FIRST_RANGE_SIZE: usize = 16;
/// The size of an ACK frame of every range kept at most, each taking at most four bytes after the first.
const FULL_SIZE: usize = FIRST_RANGE_SIZE + 4 * RANGE_COUNT_LIMIT;

/// The set's ranges, the highest first.
fn ranges(set: &BTreeSet<u64>) -> Vec<RangeInclusive<u64>> {
    let mut ranges = Vec::<RangeInclusive<u64>>::new();
    for &value in set.iter().rev() {
        match ranges.last_mut() {
            Some(range) if *range.start() == value + 1 => *range = value..=*range.end(),
            _ => ranges.push(value..=value),
        }
    }
    ranges
}

/// What the model expects to be waiting for an acknowledgment.
#[derive(Default)]
struct Waiting {
    /// The packets recorded since an ACK frame acknowledged them all.
    packets: BTreeSet<u64>,
    /// When the earliest ack-eliciting one was received, how many there are, and whether one calls for an acknowledgment at once.
    since: Option<Duration>,
    count: u32,
    immediate: bool,
}

/// Checks that an acknowledgment is due exactly when the model says, while no range was forgotten, and at least as soon after.
fn check_deadline(received: &ReceivedPackets, waiting: &Waiting, exceeded: bool) {
    let deadline = received.ack_deadline(DELAY);
    match waiting.since {
        Some(since) if waiting.immediate => assert_eq!(deadline, Some(since)),
        Some(since) if !exceeded => assert_eq!(deadline, Some(since + DELAY)),
        // Once a range was forgotten, a packet may count as after a gap that the set fills.
        Some(since) => assert!(deadline == Some(since) || deadline == Some(since + DELAY)),
        None => assert_eq!(deadline, None),
    }
}

fuzz_target!(|input: &[u8]| {
    let mut received = ReceivedPackets::new();
    let mut set = BTreeSet::new();
    // Whether the set has needed more ranges than are kept, and the highest packet number not recorded that counted as a duplicate.
    let mut exceeded = false;
    let mut duplicate_floor: Option<u64> = None;
    let mut time = Duration::from_secs(1);
    let mut largest_time = None;
    let mut largest_ack_eliciting: Option<u64> = None;
    let mut waiting = Waiting::default();
    for operation in input.as_chunks::<4>().0 {
        // Times mostly advance, but a packet held for its keys may be recorded with an earlier one.
        let step = Duration::from_micros(u64::from(operation[3] & 0x7f) * 97);
        let at = if operation[3] & 0x80 != 0 {
            time.saturating_sub(step)
        } else {
            time += step;
            time
        };
        let value = u64::from(operation[0] & 0x3f) << 8 | u64::from(operation[1]);
        let number = PacketNumber::new(value).unwrap();
        if operation[0] & 0x80 != 0 {
            // Write an ACK frame into room of the operation's size, and send it if the operation says so.
            let mut output = vec![0; usize::from(operation[2] >> 1) * 8];
            let exponent = operation[0] & 7;
            let Some(encoding) = received.encode_ack(&mut output, time, exponent) else {
                // Nothing received, or not even the first range fits.
                assert!(set.is_empty() || output.len() < FIRST_RANGE_SIZE);
                continue;
            };
            let (Frame::Ack(frame), size) = Frame::parse(&output[..encoding.size]).unwrap() else {
                panic!("an ACK frame");
            };
            assert_eq!(size, encoding.size);
            assert_eq!(frame.largest(), *set.last().unwrap());
            let delay = time.saturating_sub(largest_time.unwrap()).as_micros() as u64;
            assert_eq!(frame.delay(), delay >> exponent);
            let listed: Vec<_> = frame.ranges().collect();
            assert!(listed.len() <= RANGE_COUNT_LIMIT);
            assert_eq!(listed.len(), encoding.range_count);
            // The set's highest ranges, except that the lowest listed may start higher, once a packet below it was forgotten.
            let expected = ranges(&set);
            let lowest = listed.len() - 1;
            assert_eq!(listed[..lowest], expected[..lowest]);
            assert_eq!(listed[lowest].end(), expected[lowest].end());
            assert!(listed[lowest].start() >= expected[lowest].start());
            assert!(exceeded || listed[lowest] == expected[lowest]);
            if output.len() >= FULL_SIZE {
                if !exceeded {
                    assert_eq!(listed, expected);
                }
                // Every packet number not recorded that counted as a duplicate is below every range kept.
                assert!(duplicate_floor.is_none_or(|floor| floor < *listed[lowest].start()));
            }
            // Writing alone changes nothing.
            assert_eq!(received.has_unacknowledged(), !waiting.packets.is_empty());
            if operation[2] & 1 == 0 {
                continue;
            }
            received.on_ack_sent(encoding);
            let all_listed = waiting
                .packets
                .iter()
                .all(|value| listed.iter().any(|range| range.contains(value)));
            if all_listed {
                assert!(!received.has_unacknowledged());
                assert_eq!(received.ack_deadline(DELAY), None);
            } else if !exceeded {
                assert!(received.has_unacknowledged());
            }
            // Room for every range kept lists every packet that can still be acknowledged.
            if output.len() >= FULL_SIZE {
                assert!(!received.has_unacknowledged());
            }
            if !received.has_unacknowledged() {
                waiting = Waiting::default();
            }
            check_deadline(&received, &waiting, exceeded);
            continue;
        }
        let duplicate = received.is_duplicate(number);
        if set.contains(&value) {
            assert!(duplicate, "{value} was recorded");
            continue;
        } else if duplicate {
            assert!(
                exceeded,
                "{value} counted as a duplicate with every range kept"
            );
            duplicate_floor = Some(duplicate_floor.map_or(value, |floor| floor.max(value)));
            continue;
        }
        assert!(
            duplicate_floor.is_none_or(|floor| value > floor),
            "{value} came back"
        );
        let ack_eliciting = operation[2] & 1 != 0;
        received.insert(number, ack_eliciting, at);
        set.insert(value);
        if set.last() == Some(&value) {
            largest_time = Some(at);
        }
        exceeded |= ranges(&set).len() > RANGE_COUNT_LIMIT;
        assert_eq!(received.largest(), PacketNumber::new(*set.last().unwrap()));
        assert!(received.has_unacknowledged());
        waiting.packets.insert(value);
        if ack_eliciting {
            // Reordered, or after a gap above the largest ack-eliciting packet, counting the first as following −1; packets not ack-eliciting fill gaps.
            let reordered = match largest_ack_eliciting {
                Some(largest) if value < largest => true,
                Some(largest) => (largest + 1..value).any(|missing| !set.contains(&missing)),
                None => (0..value).any(|missing| !set.contains(&missing)),
            };
            largest_ack_eliciting = Some(largest_ack_eliciting.map_or(value, |l| l.max(value)));
            waiting.count += 1;
            waiting.immediate |= reordered || waiting.count >= 2;
            waiting.since = Some(waiting.since.map_or(at, |since| since.min(at)));
        }
        check_deadline(&received, &waiting, exceeded);
    }
});
