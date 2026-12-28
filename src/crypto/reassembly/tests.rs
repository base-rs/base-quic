// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{CRYPTO_BUFFER_SIZE_LIMIT, Reassembly};
use crate::TransportErrorCode;

const LIMIT: u64 = CRYPTO_BUFFER_SIZE_LIMIT as u64;

/// The stream's bytes: each the low byte of its offset, mixed so that a misplaced byte shows.
fn stream(size: usize) -> Vec<u8> {
    (0..size)
        .map(|offset| (offset ^ offset >> 8) as u8)
        .collect()
}

/// Receives the frames at `offsets`, of `stream`'s bytes, returning what was delivered.
fn receive(stream: &[u8], frames: &[(u64, usize)]) -> Vec<u8> {
    let mut reassembly = Reassembly::default();
    let mut delivered = Vec::new();
    for &(offset, size) in frames {
        let data = &stream[offset as usize..offset as usize + size];
        reassembly
            .receive(offset, data, |data| {
                delivered.extend_from_slice(data);
                Ok(())
            })
            .unwrap();
    }
    delivered
}

#[test]
fn data_in_order_reaches_the_session_without_a_copy() {
    let data = stream(100);
    let mut reassembly = Reassembly::default();
    let mut pointers = Vec::new();
    for (offset, size) in [(0, 40), (40, 60)] {
        let frame = &data[offset..offset + size];
        reassembly
            .receive(offset as u64, frame, |given| {
                pointers.push((given.as_ptr(), given.len()));
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(pointers, [(data.as_ptr(), 40), (data[40..].as_ptr(), 60)]);
    assert!(reassembly.buffer.is_empty());
}

#[test]
fn duplicates_overlaps_and_empty_frames_deliver_each_byte_once() {
    let data = stream(300);
    let frames = [
        (0, 100),
        (0, 100),
        (50, 100),
        (250, 0),
        (200, 100),
        (150, 100),
        (120, 10),
        (0, 0),
    ];
    assert_eq!(receive(&data, &frames), data);
    // An empty frame beyond the window is no more than empty.
    let mut reassembly = Reassembly::default();
    assert_eq!(
        reassembly.receive(10 * LIMIT, &[], |_| unreachable!()),
        Ok(())
    );
    assert!(reassembly.buffer.is_empty());
}

#[test]
fn the_window_is_kept_while_a_gap_remains_and_freed_once_it_fills() {
    let data = stream(400);
    let mut reassembly = Reassembly::default();
    let mut delivered = Vec::new();
    for (offset, size, kept) in [
        (300, 100, true),
        (100, 100, true),
        (0, 100, true),
        (200, 100, false),
    ] {
        reassembly
            .receive(offset, &data[offset as usize..][..size], |given| {
                delivered.extend_from_slice(given);
                Ok(())
            })
            .unwrap();
        assert_eq!(!reassembly.buffer.is_empty(), kept, "after {offset}");
    }
    assert_eq!(delivered, data);
}

#[test]
fn a_frame_may_end_at_most_the_limit_past_the_next_byte_expected() {
    let data = stream(3 * CRYPTO_BUFFER_SIZE_LIMIT);
    let mut reassembly = Reassembly::default();
    let mut delivered = 0;
    let mut count = |given: &[u8]| {
        delivered += given.len();
        Ok(())
    };
    assert_eq!(
        reassembly.receive(LIMIT - 1, &data[..2], &mut count),
        Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED)
    );
    assert_eq!(
        reassembly.receive(LIMIT - 1, &data[..1], &mut count),
        Ok(())
    );
    assert_eq!(reassembly.receive(0, &data[..1000], &mut count), Ok(()));
    assert_eq!(
        reassembly.receive(1000 + LIMIT - 10, &data[..11], &mut count),
        Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED)
    );
    assert_eq!(
        reassembly.receive(1000 + LIMIT - 10, &data[..10], &mut count),
        Ok(())
    );
    drop(count);
    assert_eq!(delivered, 1000);
}

#[test]
fn data_that_wraps_the_ring_is_delivered_in_order() {
    let data = stream(40_000);
    let frames = [
        (0, 10_000),
        (15_000, 11_000),
        (10_000, 5_000),
        (26_000, 14_000),
    ];
    assert_eq!(receive(&data, &frames), data);
    // The whole window at once, ahead of the next byte, wrapping.
    let frames = [
        (0, 10_000),
        (10_001, CRYPTO_BUFFER_SIZE_LIMIT - 1),
        (10_000, 1),
    ];
    assert_eq!(
        receive(&data, &frames),
        data[..10_000 + CRYPTO_BUFFER_SIZE_LIMIT]
    );
}

#[test]
fn a_session_that_fails_stops_the_delivery() {
    let data = stream(200);
    for failing in [0, 1] {
        let mut reassembly = Reassembly::default();
        reassembly
            .receive(100, &data[100..], |_| unreachable!())
            .unwrap();
        let mut calls = 0;
        let result = reassembly.receive(0, &data[..100], |_| {
            calls += 1;
            if calls > failing {
                Err(TransportErrorCode::PROTOCOL_VIOLATION)
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err(TransportErrorCode::PROTOCOL_VIOLATION));
        assert_eq!(calls, failing + 1);
    }
}

/// A generator of frames, from xorshift64.
struct Frames(u64);

impl Frames {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

#[test]
fn frames_in_any_order_within_the_window_deliver_the_stream() {
    let data = stream(200_000);
    for seed in 1..=40_u64 {
        let mut random = Frames(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // Frames of 1 to 1200 bytes, some repeated or overlapping, received in an order that keeps each within the window.
        let mut pending = Vec::new();
        let mut offset = 0;
        while offset < data.len() as u64 {
            let size = (1 + random.next(1200)).min(data.len() as u64 - offset);
            let start = offset.saturating_sub(random.next(4) * random.next(300));
            pending.push((start, (offset + size - start) as usize));
            offset += size;
        }
        let mut reassembly = Reassembly::default();
        let mut delivered = Vec::new();
        // Each frame is refused at most until the window reaches it, so a bound on the attempts turns a reassembly that never delivers into a failure rather than a hang.
        let mut attempts = 0;
        while !pending.is_empty() {
            attempts += 1;
            assert!(
                attempts < 100_000,
                "seed {seed}: frames are refused forever"
            );
            let window = pending.len().min(1 + random.next(12) as usize);
            let (start, size) = pending.remove(random.next(window as u64) as usize);
            let next = delivered.len() as u64;
            let result = reassembly.receive(start, &data[start as usize..][..size], |given| {
                delivered.extend_from_slice(given);
                Ok(())
            });
            if (start + size as u64).saturating_sub(next) > LIMIT {
                assert_eq!(result, Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED));
                // A sender would retransmit it once acknowledgments moved the window.
                pending.push((start, size));
            } else {
                assert_eq!(result, Ok(()));
            }
        }
        assert_eq!(delivered, data, "seed {seed}");
        assert!(reassembly.buffer.is_empty());
    }
}

#[test]
fn a_frame_ending_where_the_session_is_delivers_nothing() {
    let data = stream(10);
    let mut reassembly = Reassembly::default();
    reassembly.receive(0, &data, |_| Ok(())).unwrap();
    assert_eq!(
        reassembly.receive(5, &data[5..], |_| unreachable!()),
        Ok(())
    );
    assert_eq!(reassembly.delivered(), 10);
    assert!(!reassembly.is_waiting());
}

#[test]
fn offsets_near_the_end_of_the_range_saturate_and_are_refused() {
    let mut reassembly = Reassembly::default();
    assert_eq!(
        reassembly.receive(u64::MAX - 2, b"saturates", |_| unreachable!()),
        Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED)
    );
}

#[test]
fn a_frame_in_order_may_be_larger_than_the_window() {
    let data = stream(3 * CRYPTO_BUFFER_SIZE_LIMIT);
    // Data waiting near both ends of the window is covered by one frame larger than the window.
    let frames = [
        (LIMIT - 30, 20),
        (100, 50),
        (0, 2 * CRYPTO_BUFFER_SIZE_LIMIT),
        (2 * LIMIT, CRYPTO_BUFFER_SIZE_LIMIT),
    ];
    assert_eq!(receive(&data, &frames), data);
}

#[test]
fn a_frame_in_order_more_than_twice_the_window_past_its_ring_position_releases_only_the_ring() {
    let data = stream(3 * CRYPTO_BUFFER_SIZE_LIMIT);
    let frames = [(0, 100), (200, 10), (100, 2 * CRYPTO_BUFFER_SIZE_LIMIT)];
    assert_eq!(
        receive(&data, &frames),
        data[..100 + 2 * CRYPTO_BUFFER_SIZE_LIMIT]
    );
}
