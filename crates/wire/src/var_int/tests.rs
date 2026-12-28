// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{VarInt, VarIntRangeError};
use std::format;

/// The sample encodings of RFC 9000 Appendix A.1, the last of which is not the shortest.
const SAMPLES: [(&[u8], u64); 5] = [
    (
        &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
        151_288_809_941_952_652,
    ),
    (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
    (&[0x7b, 0xbd], 15_293),
    (&[0x25], 37),
    (&[0x40, 0x25], 37),
];

#[test]
fn decodes_the_rfc_samples() {
    for (bytes, value) in SAMPLES {
        assert_eq!(
            VarInt::decode(bytes),
            Some((VarInt::new(value).unwrap(), bytes.len()))
        );
        let mut longer = std::vec::Vec::from(bytes);
        longer.push(0xff);
        assert_eq!(
            VarInt::decode(&longer),
            Some((VarInt::new(value).unwrap(), bytes.len()))
        );
        for end in 0..bytes.len() {
            assert_eq!(VarInt::decode(&bytes[..end]), None);
        }
    }
}

#[test]
fn encodes_the_rfc_samples() {
    for (bytes, value) in SAMPLES {
        let value = VarInt::new(value).unwrap();
        let mut output = [0u8; 8];
        assert_eq!(
            value.encode_with_size(bytes.len(), &mut output),
            Some(bytes.len())
        );
        assert_eq!(&output[..bytes.len()], bytes);
    }
    let mut output = [0u8; 8];
    assert_eq!(VarInt::from(37u8).encode(&mut output), Some(1));
    assert_eq!(output[0], 0x25);
}

#[test]
fn sizes_follow_the_ranges() {
    for (value, size) in [
        (0, 1),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        ((1 << 30) - 1, 4),
        (1 << 30, 8),
        (VarInt::MAX.value(), 8),
    ] {
        let value = VarInt::new(value).unwrap();
        assert_eq!(value.size(), size);
        let mut output = [0u8; 8];
        assert_eq!(value.encode(&mut output), Some(size));
        assert_eq!(VarInt::encoded_size(output[0]), size);
        assert_eq!(VarInt::decode(&output), Some((value, size)));
        for longer in [1, 2, 4, 8].into_iter().filter(|&longer| longer >= size) {
            assert_eq!(value.encode_with_size(longer, &mut output), Some(longer));
            assert_eq!(VarInt::decode(&output), Some((value, longer)));
        }
    }
}

#[test]
fn refuses_what_it_cannot_write() {
    let mut output = [0xaau8; 8];
    let value = VarInt::from(16_384u32);
    assert_eq!(value.encode(&mut output[..3]), None);
    assert_eq!(value.encode_with_size(2, &mut output), None);
    assert_eq!(value.encode_with_size(3, &mut output), None);
    assert_eq!(value.encode_with_size(9, &mut output), None);
    assert_eq!(VarInt::from(1u8).encode_with_size(3, &mut output), None);
    assert_eq!(output, [0xaa; 8], "nothing is written");
}

#[test]
fn converts_within_range() {
    assert_eq!(VarInt::new(1 << 62), None);
    assert_eq!(VarInt::try_from(VarInt::MAX.value()), Ok(VarInt::MAX));
    assert_eq!(VarInt::try_from(1u64 << 62), Err(VarIntRangeError));
    assert_eq!(VarInt::try_from(5usize), Ok(VarInt::from(5u8)));
    assert_eq!(VarInt::try_from(usize::MAX), Err(VarIntRangeError));
    assert_eq!(VarInt::from(300u16).value(), 300);
    assert_eq!(VarInt::from(70_000u32), VarInt::from_u32(70_000));
    assert_eq!(u64::from(VarInt::from(9u8)), 9);
    assert_eq!(VarInt::default(), VarInt::from(0u8));
    assert_eq!(format!("{}", VarInt::MAX), "4611686018427387903");
    assert_eq!(format!("{VarIntRangeError}"), "value exceeds 2^62 - 1");
}
