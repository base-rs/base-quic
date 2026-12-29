// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::frame::Frame;
use std::collections::BTreeSet;
use std::ops::RangeInclusive;

const TIME: Duration = Duration::from_secs(1_000);
const DELAY: Duration = Duration::from_millis(25);

fn number(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

/// Records each of `values`, ack-eliciting, at [`TIME`].
fn received(values: impl IntoIterator<Item = u64>) -> ReceivedPackets {
    let mut packets = ReceivedPackets::new();
    for value in values {
        assert!(!packets.is_duplicate(number(value)), "{value}");
        packets.insert(number(value), true, TIME);
    }
    packets
}

/// The ranges an ACK frame written and sent now carries, the largest first, and its delay.
fn ack(packets: &mut ReceivedPackets, time: Duration) -> (Vec<RangeInclusive<u64>>, u64) {
    let mut output = [0; 1200];
    let encoding = packets.encode_ack(&mut output, time, 3).unwrap();
    packets.on_ack_sent(encoding);
    let (Frame::Ack(frame), size) = Frame::parse(&output[..encoding.size]).unwrap() else {
        panic!("an ACK frame");
    };
    assert_eq!(size, encoding.size);
    assert_eq!(frame.ranges().len(), encoding.range_count);
    (frame.ranges().collect(), frame.delay())
}

#[test]
fn packets_in_order_make_one_range_and_repeat_as_duplicates() {
    let mut packets = ReceivedPackets::default();
    assert_eq!(packets.largest(), None);
    assert!(!packets.is_duplicate(number(0)));
    assert!(!packets.has_unacknowledged());
    let mut output = [0; 64];
    assert_eq!(packets.encode_ack(&mut output, TIME, 3), None);
    for value in 0..10 {
        packets.insert(number(value), false, TIME);
    }
    assert_eq!(packets.largest(), Some(number(9)));
    assert!((0..10).all(|value| packets.is_duplicate(number(value))));
    assert!(!packets.is_duplicate(number(10)));
    assert!(!packets.is_duplicate(number(PacketNumber::MAX.value())));
    assert_eq!(ack(&mut packets, TIME).0, vec![0..=9]);
}

#[test]
fn ranges_split_by_gaps_join_when_the_gaps_fill() {
    let mut packets = received([1, 2, 5, 9, 7]);
    assert_eq!(ack(&mut packets, TIME).0, [9..=9, 7..=7, 5..=5, 1..=2]);
    for value in [0, 3, 4, 6, 8] {
        assert!(!packets.is_duplicate(number(value)), "{value}");
    }
    // Below a range, above one, and between two that it joins.
    packets.insert(number(0), true, TIME);
    packets.insert(number(3), true, TIME);
    packets.insert(number(8), true, TIME);
    assert_eq!(ack(&mut packets, TIME).0, [7..=9, 5..=5, 0..=3]);
    packets.insert(number(4), true, TIME);
    assert_eq!(ack(&mut packets, TIME).0, [7..=9, 0..=5]);
    packets.insert(number(6), true, TIME);
    assert_eq!(ack(&mut packets, TIME).0, vec![0..=9]);
    // A duplicate changes no range.
    packets.insert(number(4), true, TIME);
    assert_eq!(ack(&mut packets, TIME).0, vec![0..=9]);
    assert_eq!(packets.largest(), Some(number(9)));
}

#[test]
fn a_gap_past_the_limit_forgets_the_lowest_range() {
    // Every other packet number, from 0: one range each, up to the limit.
    let limit = RANGE_COUNT_LIMIT as u64;
    let mut packets = received((0..limit).map(|index| 2 * index));
    let (ranges, _) = ack(&mut packets, TIME);
    assert_eq!(ranges.len(), RANGE_COUNT_LIMIT);
    assert!(!packets.is_duplicate(number(1)));
    // One more gap forgets the range of 0, which then counts as received; 1 is still known to be missing.
    packets.insert(number(2 * limit), true, TIME);
    let (ranges, _) = ack(&mut packets, TIME);
    assert_eq!(ranges.len(), RANGE_COUNT_LIMIT);
    assert_eq!(ranges.first(), Some(&(2 * limit..=2 * limit)));
    assert_eq!(ranges.last(), Some(&(2..=2)));
    assert!(packets.is_duplicate(number(0)));
    assert!(!packets.is_duplicate(number(1)));
    assert!(!packets.is_duplicate(number(3)));
    // Filling a gap still joins ranges, and frees room for another.
    packets.insert(number(3), true, TIME);
    let (ranges, _) = ack(&mut packets, TIME);
    assert_eq!(ranges.len(), RANGE_COUNT_LIMIT - 1);
    assert_eq!(ranges.last(), Some(&(2..=4)));
    packets.insert(number(2 * limit + 2), true, TIME);
    let (ranges, _) = ack(&mut packets, TIME);
    assert_eq!(ranges.len(), RANGE_COUNT_LIMIT);
    assert_eq!(ranges.last(), Some(&(2..=4)));
}

#[test]
fn a_packet_below_every_range_when_they_are_full_is_forgotten_at_once() {
    let limit = RANGE_COUNT_LIMIT as u64;
    let mut packets = received((0..limit).map(|index| 10 + 2 * index));
    packets.insert(number(5), true, TIME);
    let (ranges, _) = ack(&mut packets, TIME);
    assert_eq!(ranges.len(), RANGE_COUNT_LIMIT);
    assert_eq!(ranges.last(), Some(&(10..=10)));
    // It and everything below it count as received; the gap above it does not.
    assert!((0..=5).all(|value| packets.is_duplicate(number(value))));
    assert!(!packets.is_duplicate(number(6)));
    // A packet just below the lowest range still extends it.
    packets.insert(number(9), true, TIME);
    assert_eq!(ack(&mut packets, TIME).0.last(), Some(&(9..=10)));
    // Below the floor, a packet is not recorded, and the floor stays.
    packets.insert(number(2), true, TIME);
    assert_eq!(ack(&mut packets, TIME).0.last(), Some(&(9..=10)));
    assert!(packets.is_duplicate(number(4)));
}

#[test]
fn an_acknowledgment_waits_for_the_delay_after_one_ack_eliciting_packet() {
    let mut packets = ReceivedPackets::new();
    packets.insert(number(0), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + DELAY));
    // Initial and Handshake packets: at once.
    assert_eq!(packets.ack_deadline(Duration::ZERO), Some(TIME));
    // A packet that is not ack-eliciting changes nothing, even after a gap.
    packets.insert(number(5), false, TIME + DELAY / 2);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + DELAY));
    // A second ack-eliciting packet calls for it at once, in order.
    let mut in_order = received([0]);
    in_order.insert(number(1), true, TIME + DELAY / 2);
    assert_eq!(in_order.ack_deadline(DELAY), Some(TIME));
    packets.insert(number(6), true, TIME + DELAY / 2);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    assert!(packets.has_unacknowledged());
    ack(&mut packets, TIME + DELAY);
    assert_eq!(packets.ack_deadline(DELAY), None);
    assert!(!packets.has_unacknowledged());
    // Not ack-eliciting: acknowledged only with something else.
    packets.insert(number(7), false, TIME + DELAY);
    assert_eq!(packets.ack_deadline(DELAY), None);
    assert!(packets.has_unacknowledged());
    packets.insert(number(8), true, TIME + DELAY);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + 2 * DELAY));
    // A delay too large for any transport parameter saturates the sum.
    assert_eq!(packets.ack_deadline(Duration::MAX), Some(Duration::MAX));
}

#[test]
fn an_acknowledgment_is_due_at_once_after_a_gap_or_reordering() {
    // The first ack-eliciting packet, after a gap from 0.
    let mut packets = ReceivedPackets::new();
    packets.insert(number(1), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // A gap after the largest ack-eliciting packet.
    let mut packets = received([0]);
    ack(&mut packets, TIME);
    packets.insert(number(2), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // Packets that are not ack-eliciting fill the gap: none is missing.
    let mut packets = received([0]);
    ack(&mut packets, TIME);
    packets.insert(number(1), false, TIME);
    packets.insert(number(2), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + DELAY));
    // Reordered: below the largest ack-eliciting packet, which a reordered one does not lower.
    let mut packets = received([0, 5]);
    ack(&mut packets, TIME);
    packets.insert(number(3), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    ack(&mut packets, TIME);
    packets.insert(number(4), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // In order after packets that are not ack-eliciting, which followed a gap: from 0, and from an ack-eliciting packet.
    let mut packets = ReceivedPackets::new();
    packets.insert(number(1), false, TIME);
    packets.insert(number(2), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    let mut packets = received([0]);
    ack(&mut packets, TIME);
    packets.insert(number(2), false, TIME);
    packets.insert(number(3), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // In order after packets that are not ack-eliciting with none missing.
    let mut packets = received([0]);
    ack(&mut packets, TIME);
    packets.insert(number(1), false, TIME);
    packets.insert(number(2), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + DELAY));
    // Joining the range that starts at the largest ack-eliciting packet: none missing.
    let mut packets = received([5]);
    ack(&mut packets, TIME);
    packets.insert(number(7), false, TIME);
    packets.insert(number(6), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + DELAY));
    // A packet after a gap raises the largest ack-eliciting packet, which one below it then follows.
    let mut packets = received([0]);
    packets.insert(number(1), false, TIME);
    ack(&mut packets, TIME);
    packets.insert(number(5), true, TIME);
    ack(&mut packets, TIME);
    packets.insert(number(2), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // Following the largest ack-eliciting packet directly once it was forgotten: none missing.
    let limit = RANGE_COUNT_LIMIT as u64;
    let mut packets = received([0]);
    for index in 1..=limit {
        packets.insert(number(2 * index), false, TIME);
    }
    ack(&mut packets, TIME);
    assert!(packets.is_duplicate(number(0)));
    packets.insert(number(1), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + DELAY));
    // In order on a range that grew down to just after it: none missing.
    let mut packets = received([0]);
    for index in 1..=limit {
        packets.insert(number(2 * index), false, TIME);
    }
    for index in 0..limit {
        packets.insert(number(2 * index + 1), false, TIME);
    }
    ack(&mut packets, TIME);
    packets.insert(number(2 * limit + 1), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME + DELAY));
    // One past the packet after it, with that one missing: a gap.
    let mut packets = received([0]);
    for index in 1..=limit {
        packets.insert(number(2 * index + 1), false, TIME);
    }
    ack(&mut packets, TIME);
    packets.insert(number(2), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // Below the floor, as late as can be.
    let limit = RANGE_COUNT_LIMIT as u64;
    let mut packets = received((0..=limit).map(|index| 10 + 2 * index));
    ack(&mut packets, TIME);
    packets.insert(number(2), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
}

#[test]
fn the_delay_is_since_the_largest_was_received_scaled_by_the_exponent() {
    let mut packets = ReceivedPackets::new();
    packets.insert(number(4), true, TIME);
    packets.insert(number(2), true, TIME + DELAY);
    // Since the largest, 4, not the latest; 25 ms in units of 8 µs.
    assert_eq!(ack(&mut packets, TIME + DELAY).1, 25_000 / 8);
    let mut output = [0; 64];
    let encoding = packets.encode_ack(&mut output, TIME + DELAY, 0).unwrap();
    let (Frame::Ack(frame), _) = Frame::parse(&output[..encoding.size]).unwrap() else {
        panic!("an ACK frame");
    };
    assert_eq!(frame.delay(), 25_000);
    let encoding = packets
        .encode_ack(&mut output, TIME + Duration::from_micros(2_000_001), 0)
        .unwrap();
    let (Frame::Ack(frame), _) = Frame::parse(&output[..encoding.size]).unwrap() else {
        panic!("an ACK frame");
    };
    assert_eq!(frame.delay(), 2_000_001);
    // A clock read before the packet arrived reports none; one far later, the microseconds saturate.
    assert_eq!(ack(&mut packets, TIME - DELAY).1, 0);
    assert_eq!(ack(&mut packets, Duration::MAX).1, u64::MAX >> 3);
    // Unscaled, they are bounded by the field.
    let encoding = packets.encode_ack(&mut output, Duration::MAX, 0).unwrap();
    let (Frame::Ack(frame), _) = Frame::parse(&output[..encoding.size]).unwrap() else {
        panic!("an ACK frame");
    };
    assert_eq!(frame.delay(), VarInt::MAX.value());
    // An exponent past the integer's bits, which no transport parameter allows, reports none.
    let encoding = packets.encode_ack(&mut output, Duration::MAX, 64).unwrap();
    let (Frame::Ack(frame), _) = Frame::parse(&output[..encoding.size]).unwrap() else {
        panic!("an ACK frame");
    };
    assert_eq!(frame.delay(), 0);
}

#[test]
fn an_ack_written_but_not_sent_leaves_the_acknowledgment_due() {
    let packets = received([0, 2]);
    let mut output = [0; 4];
    assert_eq!(packets.encode_ack(&mut output, TIME, 3), None);
    let mut output = [0; 64];
    assert!(packets.encode_ack(&mut output, TIME, 3).is_some());
    assert!(packets.has_unacknowledged());
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
}

#[test]
fn clearing_what_is_due_leaves_nothing_due() {
    let mut packets = received([0, 2, 4]);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    packets.clear_due();
    assert!(!packets.has_unacknowledged());
    assert_eq!(packets.ack_deadline(DELAY), None);
    // The packets stay recorded.
    assert!(packets.is_duplicate(number(2)));
}

#[test]
fn an_ack_that_leaves_out_a_range_waiting_leaves_the_acknowledgment_due() {
    let mut packets = received([0, 1, 2, 5, 6, 7]);
    ack(&mut packets, TIME);
    // Room for the first range alone, which leaves out 3: still due.
    packets.insert(number(3), true, TIME);
    let mut output = [0; 6];
    let encoding = packets.encode_ack(&mut output, TIME, 3).unwrap();
    assert_eq!(encoding.range_count, 1);
    packets.on_ack_sent(encoding);
    assert!(packets.has_unacknowledged());
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // The first range alone, when it holds every packet waiting: acknowledged.
    ack(&mut packets, TIME);
    packets.insert(number(8), true, TIME);
    let encoding = packets.encode_ack(&mut output, TIME, 3).unwrap();
    assert_eq!(encoding.range_count, 1);
    packets.on_ack_sent(encoding);
    assert!(!packets.has_unacknowledged());
    assert_eq!(packets.ack_deadline(DELAY), None);
    // Exactly reaching the lowest packet waiting, which starts a range.
    packets.insert(number(11), true, TIME);
    let encoding = packets.encode_ack(&mut output, TIME, 3).unwrap();
    assert_eq!(encoding.range_count, 1);
    packets.on_ack_sent(encoding);
    assert!(!packets.has_unacknowledged());
    // A lower packet recorded after a higher one is still waiting when the frame lists only the higher.
    ack(&mut packets, TIME);
    packets.insert(number(14), true, TIME);
    packets.insert(number(4), true, TIME);
    let encoding = packets.encode_ack(&mut output, TIME, 3).unwrap();
    assert_eq!(encoding.range_count, 1);
    packets.on_ack_sent(encoding);
    assert!(packets.has_unacknowledged());
    // Sending another frame with nothing waiting changes nothing.
    ack(&mut packets, TIME);
    let encoding = packets.encode_ack(&mut output, TIME, 3).unwrap();
    packets.on_ack_sent(encoding);
    assert!(!packets.has_unacknowledged());
}

#[test]
fn a_packet_forgotten_at_once_needs_no_acknowledgment() {
    let limit = RANGE_COUNT_LIMIT as u64;
    let mut packets = received((0..limit).map(|index| 10 + 2 * index));
    ack(&mut packets, TIME);
    packets.insert(number(5), true, TIME);
    assert_eq!(packets.ack_deadline(DELAY), Some(TIME));
    // Every range listed: nothing more can be acknowledged.
    let (ranges, _) = ack(&mut packets, TIME);
    assert_eq!(ranges.len(), RANGE_COUNT_LIMIT);
    assert!(!packets.has_unacknowledged());
    assert_eq!(packets.ack_deadline(DELAY), None);
}

#[test]
fn packet_numbers_up_to_the_largest_are_recorded() {
    let max = PacketNumber::MAX.value();
    // Alone, then in order up to it.
    let mut packets = received([max]);
    assert!(packets.is_duplicate(PacketNumber::MAX));
    assert_eq!(ack(&mut packets, TIME).0, vec![max..=max]);
    let mut packets = received([max - 2, max - 1, max]);
    assert_eq!(ack(&mut packets, TIME).0, vec![max - 2..=max]);
    // Filling a gap below it.
    let mut packets = received([max - 2, max]);
    packets.insert(number(max - 1), true, TIME);
    assert_eq!(ack(&mut packets, TIME).0, vec![max - 2..=max]);
}

#[test]
fn the_earliest_packet_waiting_sets_the_deadline() {
    // A packet held for its keys, recorded after a later one.
    let mut held = ReceivedPackets::new();
    held.insert(number(3), true, TIME + DELAY);
    held.insert(number(2), true, TIME);
    assert_eq!(held.ack_deadline(DELAY), Some(TIME));
}

#[test]
fn debug_shows_the_ranges_in_use() {
    let packets = received([1, 2, 5]);
    let debug = format!("{packets:?}");
    assert!(debug.starts_with("ReceivedPackets { ranges: [Range { start: 1, end: 2 }, Range { start: 5, end: 5 }], floor: 0,"), "{debug}");
}

#[test]
fn packets_in_any_order_match_a_set_of_them() {
    // A deterministic shuffle of packet numbers with gaps and repeats, against a set as the model.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..200 {
        let mut packets = ReceivedPackets::new();
        let mut model = BTreeSet::new();
        let spread = 1 + round % 300;
        for step in 0..400 {
            let value = step / 2 + next() % spread;
            let duplicate = packets.is_duplicate(number(value));
            // Never a packet received before; a packet not received only below the floor.
            if model.contains(&value) {
                assert!(duplicate, "{value}");
            } else if duplicate {
                assert!(value < packets.floor, "{value}");
                continue;
            }
            packets.insert(number(value), true, TIME);
            model.insert(value);
            assert_eq!(
                packets.largest().map(PacketNumber::value),
                model.last().copied()
            );
        }
        // The ranges are the model's above the floor, the newest first.
        let mut expected = Vec::<RangeInclusive<u64>>::new();
        for &value in model.iter().filter(|&&value| value >= packets.floor) {
            match expected.last_mut() {
                Some(range) if *range.end() + 1 == value => *range = *range.start()..=value,
                _ => expected.push(value..=value),
            }
        }
        expected.reverse();
        assert!(expected.len() <= RANGE_COUNT_LIMIT);
        assert_eq!(ack(&mut packets, TIME).0, expected, "round {round}");
    }
}
