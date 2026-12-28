// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Decodes arbitrary bytes as a variable-length integer and checks that encoding the value with the size decoded gives the same bytes.

#![no_main]

use base_quic_wire::VarInt;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((value, size)) = VarInt::decode(input) else {
        assert!(input.is_empty() || input.len() < VarInt::encoded_size(input[0]));
        return;
    };
    assert_eq!(size, VarInt::encoded_size(input[0]));
    assert!(value.size() <= size);
    let mut output = [0u8; VarInt::SIZE_LIMIT];
    assert_eq!(value.encode_with_size(size, &mut output), Some(size));
    assert_eq!(&output[..size], &input[..size]);
    let shortest = value.encode(&mut output).unwrap();
    assert_eq!(VarInt::decode(&output[..shortest]), Some((value, shortest)));
});
