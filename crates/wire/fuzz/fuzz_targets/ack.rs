// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Records arbitrary packet numbers in a `ReceivedPackets` and writes ACK frames between them, against a set of every packet number recorded. A packet recorded is always a duplicate; one not recorded is a duplicate only below the lowest range an ACK lists, stays one, and never is while the set has needed no more ranges than are kept. Each ACK frame reads back, and lists the set's highest ranges, exactly while none was forgotten, with the delay since the largest arrived. An acknowledgment is due exactly while an ack-eliciting packet waits, by the delay after the first, and at once after the second.

#![no_main]

use base_quic::ack::{RANGE_COUNT_LIMIT, ReceivedPackets};
use base_quic::frame::Frame;
use base_quic::wire::PacketNumber;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::time::Duration;

const DELAY: Duration = Duration::from_millis(25);

/// Room enough for an ACK frame's first range, whose values stay below 2^14 and delay below 2^30: and for all of them, each range taking at most four bytes after it.
const FIRST_RANGE_ROOM: usize = 16;
const FULL_ROOM: usize = FIRST_RANGE_ROOM + 4 * RANGE_COUNT_LIMIT;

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

fuzz_target!(|input: &[u8]| {
    let mut packets = ReceivedPackets::new();
    let mut set = BTreeSet::new();
    // Whether the set has needed more ranges than are kept, and the lowest packet number not recorded that counted as a duplicate.
    let mut exceeded = false;
    let mut duplicate_floor: Option<u64> = None;
    let mut time = Duration::from_secs(1);
    let mut largest_time = None;
    let mut waiting: Option<(Duration, u32)> = None;
    for operation in input.as_chunks::<4>().0 {
        time += Duration::from_micros(u64::from(operation[3]) * 97);
        let base = u64::from(operation[0] & 0x3f);
        let value = base << 8 | u64::from(operation[1]);
        let number = PacketNumber::new(value).unwrap();
        if operation[0] & 0x80 != 0 {
            // Write an ACK frame into room of the operation's size.
            let mut output = vec![0; usize::from(operation[2]) * 8];
            let encoding = packets.encode_ack(&mut output, time, operation[0] & 7);
            let Some(encoding) = encoding else {
                // Nothing received, or not even the first range fits.
                assert!(set.is_empty() || output.len() < FIRST_RANGE_ROOM);
                continue;
            };
            let (Frame::Ack(frame), size) = Frame::parse(&output[..encoding.size]).unwrap() else {
                panic!("an ACK frame");
            };
            assert_eq!(size, encoding.size);
            assert_eq!(frame.largest(), *set.last().unwrap());
            let delay = time.saturating_sub(largest_time.unwrap()).as_micros() as u64;
            assert_eq!(frame.delay(), delay >> (operation[0] & 7));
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
            if output.len() >= FULL_ROOM {
                if !exceeded {
                    assert_eq!(listed, expected);
                }
                // Every packet number not recorded that counted as a duplicate is below every range kept.
                let lowest = *listed.last().unwrap().start();
                assert!(duplicate_floor.is_none_or(|floor| floor < lowest));
            }
            assert!(!packets.has_unacknowledged());
            assert_eq!(packets.ack_deadline(DELAY), None);
            waiting = None;
            continue;
        }
        let duplicate = packets.is_duplicate(number);
        if set.contains(&value) {
            assert!(duplicate, "{value} was recorded");
        } else if duplicate {
            assert!(
                exceeded,
                "{value} counted as a duplicate with every range kept"
            );
            duplicate_floor = Some(duplicate_floor.map_or(value, |floor| floor.max(value)));
            continue;
        } else {
            assert!(
                duplicate_floor.is_none_or(|floor| value > floor),
                "{value} came back"
            );
        }
        let ack_eliciting = operation[2] & 1 != 0;
        packets.insert(number, ack_eliciting, time);
        if set.insert(value) && set.last() == Some(&value) {
            largest_time = Some(time);
        }
        exceeded |= ranges(&set).len() > RANGE_COUNT_LIMIT;
        assert_eq!(packets.largest(), PacketNumber::new(*set.last().unwrap()));
        assert!(packets.has_unacknowledged());
        if ack_eliciting {
            let (first, count) = waiting.get_or_insert((time, 0));
            *count += 1;
            let deadline = packets.ack_deadline(DELAY).unwrap();
            assert!(deadline == *first || deadline == *first + DELAY);
            if *count >= 2 {
                assert_eq!(deadline, *first);
            }
        } else {
            assert_eq!(packets.ack_deadline(DELAY).is_some(), waiting.is_some());
        }
    }
});
