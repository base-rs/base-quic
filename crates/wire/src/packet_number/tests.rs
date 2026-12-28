// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{PacketNumber, PacketNumberError};
use std::format;

fn number(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

#[test]
fn bounds() {
    assert_eq!(PacketNumber::new((1 << 62) - 1), Some(PacketNumber::MAX));
    assert_eq!(PacketNumber::new(1 << 62), None);
    assert_eq!(number(7).value(), 7);
    assert_eq!(PacketNumber::default(), number(0));
}

/// RFC 9000 Appendix A.2's examples: 29,519 packets outstanding need 16 bits, and 65,611 need 24.
#[test]
fn encoded_size_follows_the_examples() {
    let largest = Some(number(0xabe8b3));
    assert_eq!(number(0xac5c02).encoded_size(largest), 2);
    assert_eq!(number(0xace8fe).encoded_size(largest), 3);
}

/// The size spans more than twice the unacknowledged range, as RFC 9000 §17.1 states, which at exact powers of two is a byte more than Appendix A.2's pseudocode.
#[test]
fn encoded_size_spans_more_than_twice_the_unacknowledged() {
    assert_eq!(number(0).encoded_size(None), 1);
    assert_eq!(number(126).encoded_size(None), 1, "127 unacknowledged");
    assert_eq!(number(127).encoded_size(None), 2, "128 unacknowledged");
    let largest = Some(number(1000));
    assert_eq!(number(1000 + 127).encoded_size(largest), 1);
    assert_eq!(number(1000 + 128).encoded_size(largest), 2);
    assert_eq!(number(1000 + (1 << 15) - 1).encoded_size(largest), 2);
    assert_eq!(number(1000 + (1 << 15)).encoded_size(largest), 3);
    assert_eq!(number(1000 + (1 << 23)).encoded_size(largest), 4);
    assert_eq!(
        number(1000 + (1 << 40)).encoded_size(largest),
        4,
        "too many in flight"
    );
    // A number at or below the largest acknowledged, which a sender never sends, still has a size.
    assert_eq!(number(10).encoded_size(largest), 1);
}

#[test]
fn encodes_the_least_significant_bytes() {
    let mut output = [0xaau8; 5];
    assert_eq!(number(0xac5c02).encode(2, &mut output), Some(2));
    assert_eq!(output, [0x5c, 0x02, 0xaa, 0xaa, 0xaa]);
    assert_eq!(number(0x0012_3456_789a).encode(4, &mut output), Some(4));
    assert_eq!(output[..4], [0x34, 0x56, 0x78, 0x9a]);
    let mut short = [0xaau8; 2];
    assert_eq!(number(1).encode(3, &mut short), None);
    assert_eq!(number(1).encode(0, &mut output), None);
    assert_eq!(number(1).encode(5, &mut output), None);
    assert_eq!(short, [0xaa; 2], "nothing is written");
}

/// RFC 9000 Appendix A.3's example.
#[test]
fn decodes_the_example() {
    assert_eq!(
        PacketNumber::decode(0x9b32, 2, Some(number(0xa82f30ea))),
        Ok(number(0xa82f9b32))
    );
}

#[test]
fn decodes_around_the_expected_number() {
    // With nothing received, the expected number is 0.
    assert_eq!(PacketNumber::decode(0, 1, None), Ok(number(0)));
    assert_eq!(PacketNumber::decode(0x80, 1, None), Ok(number(0x80)));
    assert_eq!(
        PacketNumber::decode(0x81, 1, None),
        Ok(number(0x81)),
        "no window below 0"
    );
    // A candidate more than half a window below the expected number is in the next window.
    assert_eq!(
        PacketNumber::decode(0x01, 1, Some(number(0x1fe))),
        Ok(number(0x201))
    );
    // One more than half a window above is in the previous window.
    assert_eq!(
        PacketNumber::decode(0xff, 1, Some(number(0x200))),
        Ok(number(0x1ff))
    );
    // Exactly half a window above the expected number stays.
    assert_eq!(
        PacketNumber::decode(0x81, 1, Some(number(0x100))),
        Ok(number(0x181))
    );
}

/// Every number a sender truncates to the size it chooses decodes back, from either side of the window, for every size.
#[test]
fn truncation_round_trips() {
    let mut output = [0u8; 4];
    for largest in [0u64, 1, 200, 0xffff, 0xa82f30ea, (1 << 62) - (1 << 33)] {
        for offset in [
            1u64,
            2,
            100,
            127,
            128,
            0x7fff,
            0x8000,
            0x7f_ffff,
            0x7fff_ffff,
        ] {
            let sent = number(largest + offset);
            // The receiver last saw anything from the acknowledged number up to the one before this.
            for received in [largest, largest + offset - 1] {
                let size = sent.encoded_size(Some(number(largest)));
                sent.encode(size, &mut output).unwrap();
                let truncated = output[..size]
                    .iter()
                    .fold(0u32, |value, &byte| value << 8 | u32::from(byte));
                assert_eq!(
                    PacketNumber::decode(truncated, size, Some(number(received))),
                    Ok(sent),
                    "largest {largest:#x}, sent {:#x}, received {received:#x}",
                    sent.value()
                );
            }
        }
    }
}

#[test]
fn refuses_malformed_or_impossible_numbers() {
    assert_eq!(PacketNumber::decode(0, 0, None), Err(PacketNumberError));
    assert_eq!(PacketNumber::decode(0, 5, None), Err(PacketNumberError));
    assert_eq!(PacketNumber::decode(0x100, 1, None), Err(PacketNumberError));
    // Near the end of the space, a candidate half a window or more below the expected number stays below 2^62 rather than moving up a window.
    assert_eq!(
        PacketNumber::decode(0x00, 1, Some(number((1 << 62) - 2))),
        Ok(number((1 << 62) - 256))
    );
    // A candidate more than half a window above moves down, there as anywhere.
    let last = Some(PacketNumber::MAX);
    assert_eq!(
        PacketNumber::decode(0xfe, 1, last),
        Ok(number((1 << 62) - 2))
    );
    // Nothing can follow the largest packet number.
    assert_eq!(PacketNumber::decode(0x00, 1, last), Err(PacketNumberError));
    assert_eq!(
        format!("{PacketNumberError}"),
        "truncated packet number is malformed or beyond the largest"
    );
}

/// A candidate exactly half a window below the expected number moves up a window, as RFC 9000 Appendix A.3's `<=` makes it: the two candidates are equally near, and the later one wins.
#[test]
fn ties_go_to_the_later_candidate() {
    // Expected 0x1ff: 0x17f is 0x80 below, and 0x27f 0x80 above.
    assert_eq!(
        PacketNumber::decode(0x7f, 1, Some(number(0x1fe))),
        Ok(number(0x27f))
    );
    // One less below is nearer, and stays.
    assert_eq!(
        PacketNumber::decode(0x80, 1, Some(number(0x1fe))),
        Ok(number(0x180))
    );
}
