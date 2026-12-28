// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Reads the frames of arbitrary payloads, checking that every frame read is written back at the size measured and reads back the same, that ACK ranges descend with gaps between them, and that reading stops at the first error.

#![no_main]

use base_quic::frame::{Frame, Frames};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|payload: &[u8]| {
    let mut read = 0;
    let mut frames = Frames::new(payload);
    for result in frames.by_ref() {
        let Ok(frame) = result else {
            break;
        };
        let (parsed, size) = Frame::parse(&payload[read..]).unwrap();
        assert_eq!(parsed, frame);
        read += size;
        if let Frame::Ack(ack) = frame {
            let ranges = ack.ranges();
            let count = ranges.len();
            let mut previous: Option<u64> = None;
            for range in ranges.clone() {
                assert!(range.start() <= range.end());
                if let Some(smallest) = previous {
                    assert!(*range.end() + 2 <= smallest, "ranges descend with a gap");
                }
                previous = Some(*range.start());
            }
            assert_eq!(ranges.count(), count);
            assert_eq!(Some(ack.smallest()), previous);
            assert!(*ack.ranges().next().unwrap().end() == ack.largest());
        }
        let mut output = [0u8; 2048];
        let written = frame
            .encode(&mut output)
            .expect("a frame read is written back");
        assert_eq!(written, frame.encoded_size());
        assert_eq!(Frame::parse(&output[..written]), Ok((frame, written)));
    }
    assert!(frames.next().is_none(), "reading ends after an error");
});
