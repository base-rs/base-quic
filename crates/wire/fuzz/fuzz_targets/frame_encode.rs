// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Writes ACK frames for arbitrary descending ranges and ECN counts, and STREAM headers for arbitrary fields, into arbitrary room, checking that what is written reads back: the ranges written are the first ones given, in order, and as many as fit, up to the limit; and a header with its data reads back as the STREAM frame it describes.

#![no_main]

use base_quic::frame::{
    ACK_RANGE_COUNT_LIMIT, AckFrame, EcnCounts, Frame, StreamFrame, StreamHeader,
};
use libfuzzer_sys::fuzz_target;

/// The largest value a variable-length integer holds.
const VALUE_LIMIT: u64 = (1 << 62) - 1;

/// The room to write into, below 1500 bytes once reduced; the ACK frame's largest packet number, delay, steps and ECN counts; and the STREAM header's fields.
type Input = (u16, AckInput, StreamInput);

/// Each step is a range's gap below the one before, less 2, and its size, less 1.
type AckInput = (u64, u64, Vec<(u16, u16)>, Option<(u32, u32, u32)>);

/// The stream, offset, size and whether the data ends the stream.
type StreamInput = (u64, u64, Option<u8>, bool);

fuzz_target!(|input: Input| {
    let (room, ack_input, stream_input) = input;
    let room = usize::from(room % 1500);
    ack(ack_input, room);
    stream(stream_input, room);
});

fn ack((largest, delay, steps, ecn): AckInput, room: usize) {
    // Descending ranges from `largest`, stopping before 0 is passed.
    let largest = largest & VALUE_LIMIT;
    let mut ranges = Vec::new();
    let mut end = Some(largest);
    for &(gap, size) in steps.iter().take(100) {
        let Some(top) = end else { break };
        let bottom = top.saturating_sub(u64::from(size));
        ranges.push(bottom..=top);
        end = bottom.checked_sub(u64::from(gap) + 2);
    }
    let ecn = ecn.map(|(ect0, ect1, ce)| EcnCounts {
        ect0: ect0.into(),
        ect1: ect1.into(),
        ce: ce.into(),
    });
    let delay = delay & VALUE_LIMIT;
    let mut output = vec![0u8; room];
    let Some(encoding) = AckFrame::encode(&mut output, delay, ranges.iter().cloned(), ecn) else {
        // Only no ranges, or too little room for the first, is refused.
        if let Some(first) = ranges.first() {
            let mut more = [0u8; 64];
            let alone = AckFrame::encode(&mut more, delay, [first.clone()], ecn).unwrap();
            assert!(alone.size > room);
        }
        return;
    };
    assert!(encoding.size <= room);
    let written = ACK_RANGE_COUNT_LIMIT.min(ranges.len());
    assert!((1..=written).contains(&encoding.range_count));
    let Ok((Frame::Ack(ack), size)) = Frame::parse(&output[..encoding.size]) else {
        panic!("an ACK frame written reads back");
    };
    assert_eq!(size, encoding.size);
    assert_eq!(
        (ack.largest(), ack.delay(), ack.ecn()),
        (largest, delay, ecn)
    );
    assert!(
        ack.ranges()
            .eq(ranges[..encoding.range_count].iter().cloned())
    );
    // The next range would not have fitted.
    if encoding.range_count < written {
        let next = &ranges[..encoding.range_count + 1];
        let mut more = vec![0u8; 4096];
        let with_next = AckFrame::encode(&mut more, delay, next.iter().cloned(), ecn).unwrap();
        assert_eq!(with_next.range_count, next.len());
        assert!(with_next.size > room);
    }
}

fn stream((stream_id, offset, size, fin): StreamInput, room: usize) {
    let header = StreamHeader {
        stream_id: stream_id & VALUE_LIMIT,
        offset: offset & VALUE_LIMIT,
        size: size.map(usize::from),
        fin,
    };
    // Without a size, the header checks the offset alone, so data that runs to the end must itself end by the limit.
    let data_size = size.map_or_else(
        || (VALUE_LIMIT - header.offset).min(16) as usize,
        usize::from,
    );
    let data = [0xa5u8; 255];
    let mut output = vec![0u8; room + data_size];
    let Some(written) = header.encode(&mut output[..room]) else {
        assert!(
            header.encoded_size() > room || header.offset + data_size as u64 > VALUE_LIMIT,
            "only a header without room, or data past the limit, is refused"
        );
        return;
    };
    assert_eq!(written, header.encoded_size());
    output[written..written + data_size].copy_from_slice(&data[..data_size]);
    let (frame, read) = Frame::parse(&output[..written + data_size])
        .expect("a header written with its data reads back");
    assert_eq!(read, written + data_size);
    assert_eq!(
        frame,
        Frame::Stream(StreamFrame {
            stream_id: header.stream_id,
            offset: header.offset,
            data: &data[..data_size],
            fin,
        })
    );
}
