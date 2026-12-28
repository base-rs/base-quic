// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

// ACK frames of one range are written as arrays of one range, which is what they are.
#![allow(clippy::single_range_in_vec_init)]

use super::{
    ACK_RANGE_COUNT_LIMIT, AckEncoding, AckFrame, ConnectionClose, EcnCounts, Frame, FrameError,
    FrameErrorKind, Frames, PacketKind, StreamFrame, StreamHeader,
};
use crate::TransportErrorCode;
use std::{format, ops::RangeInclusive, vec, vec::Vec};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn parse(input: &[u8]) -> Result<(Frame<'_>, usize), FrameError> {
    Frame::parse(input)
}

fn malformed(frame_type: u64) -> FrameError {
    FrameError {
        frame_type,
        kind: FrameErrorKind::Malformed,
    }
}

/// RFC 9001 Appendix A.2: the client's first CRYPTO frame, holding its ClientHello, then the PADDING that fills the payload to 1162 bytes.
const CLIENT_CRYPTO: &str = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff";

/// RFC 9001 Appendix A.3: the server's payload, an ACK and a CRYPTO frame holding its ServerHello.
const SERVER_PAYLOAD: &str = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304";

#[test]
fn reads_the_client_initial_payload() {
    let mut payload = hex(CLIENT_CRYPTO);
    payload.resize(1162, 0);
    let frames: Vec<_> = Frames::new(&payload).map(Result::unwrap).collect();
    let [
        Frame::Crypto { offset: 0, data },
        Frame::Padding { size: padding },
    ] = frames[..]
    else {
        panic!("{frames:?}");
    };
    assert_eq!(data.len(), 0xf1);
    assert_eq!(
        data[..4],
        [0x01, 0x00, 0x00, 0xed],
        "a ClientHello of 237 bytes"
    );
    assert_eq!(4 + data.len() + padding, 1162);
    assert!(frames[0].is_ack_eliciting() && !frames[1].is_ack_eliciting());
}

#[test]
fn reads_the_server_initial_payload() {
    let payload = hex(SERVER_PAYLOAD);
    let mut frames = Frames::new(&payload);
    let Some(Ok(Frame::Ack(ack))) = frames.next() else {
        panic!("an ACK frame");
    };
    assert_eq!((ack.largest(), ack.delay(), ack.ecn()), (0, 0, None));
    assert_eq!(ack.ranges().collect::<Vec<_>>(), [0..=0]);
    assert_eq!(ack.smallest(), 0);
    let Some(Ok(Frame::Crypto { offset: 0, data })) = frames.next() else {
        panic!("a CRYPTO frame");
    };
    assert_eq!(data.len(), 0x5a);
    assert_eq!(data[0], 0x02, "a ServerHello");
    assert!(frames.next().is_none());
}

/// One of every frame, with values that take each size of integer.
fn every_frame<'a>(ranges: &'a [u8], token: &'a [u8; 16]) -> Vec<Frame<'a>> {
    vec![
        Frame::Padding { size: 3 },
        Frame::Ping,
        Frame::Ack(AckFrame {
            largest: 1000,
            delay: 70,
            ecn: None,
            first_range: 2,
            range_count: 2,
            ranges,
        }),
        Frame::Ack(AckFrame {
            largest: 1 << 40,
            delay: 0,
            ecn: Some(EcnCounts {
                ect0: 1,
                ect1: 1 << 20,
                ce: 1 << 35,
            }),
            first_range: 0,
            range_count: 0,
            ranges: &[],
        }),
        Frame::ResetStream {
            stream_id: 4,
            error_code: 0x0100,
            final_size: 1 << 33,
        },
        Frame::StopSending {
            stream_id: 2,
            error_code: 7,
        },
        Frame::Crypto {
            offset: 1200,
            data: b"handshake",
        },
        Frame::NewToken { token: b"a token" },
        Frame::Stream(StreamFrame {
            stream_id: 0,
            offset: 0,
            data: b"",
            fin: true,
        }),
        Frame::Stream(StreamFrame {
            stream_id: 1 << 20,
            offset: 77,
            data: b"stream data",
            fin: false,
        }),
        Frame::MaxData { maximum: 1 << 30 },
        Frame::MaxStreamData {
            stream_id: 8,
            maximum: 65536,
        },
        Frame::MaxStreams {
            bidirectional: true,
            maximum: 1 << 60,
        },
        Frame::MaxStreams {
            bidirectional: false,
            maximum: 3,
        },
        Frame::DataBlocked { limit: 9 },
        Frame::StreamDataBlocked {
            stream_id: 12,
            limit: 100,
        },
        Frame::StreamsBlocked {
            bidirectional: true,
            limit: 100,
        },
        Frame::StreamsBlocked {
            bidirectional: false,
            limit: 1 << 60,
        },
        Frame::NewConnectionId {
            sequence: 5,
            retire_prior_to: 5,
            connection_id: &[0xaa; 20],
            reset_token: token,
        },
        Frame::RetireConnectionId { sequence: 3 },
        Frame::PathChallenge {
            data: [1, 2, 3, 4, 5, 6, 7, 8],
        },
        Frame::PathResponse { data: [8; 8] },
        Frame::ConnectionClose(ConnectionClose {
            error_code: TransportErrorCode::PROTOCOL_VIOLATION.0,
            frame_type: Some(0x08),
            reason: b"no",
        }),
        Frame::ConnectionClose(ConnectionClose {
            error_code: 0x10c,
            frame_type: None,
            reason: b"",
        }),
        Frame::HandshakeDone,
        Frame::Datagram { data: b"datagram" },
    ]
}

/// Ranges 988..=996 and 978..=983 below a first range of 998..=1000.
const ACK_RANGES: [u8; 4] = [0, 8, 3, 5];

/// Every frame reads back as written, at the size measured, and fails cleanly when the room or the input is short.
#[test]
fn every_frame_round_trips() {
    let token = [0x5a; 16];
    for frame in every_frame(&ACK_RANGES, &token) {
        let mut output = [0u8; 128];
        let size = frame.encode(&mut output).unwrap();
        assert_eq!(size, frame.encoded_size(), "{frame:?}");
        assert_eq!(parse(&output[..size]), Ok((frame, size)));
        let frame_type = frame.frame_type();
        for short in 0..size {
            assert_eq!(
                frame.encode(&mut output[..short]),
                None,
                "{frame:?} in {short}"
            );
        }
        frame.encode(&mut output).unwrap();
        for short in 1..size {
            match frame {
                // A shorter run of PADDING is still PADDING.
                Frame::Padding { .. } => {
                    assert_eq!(
                        parse(&output[..short]),
                        Ok((Frame::Padding { size: short }, short))
                    );
                }
                _ => assert_eq!(
                    parse(&output[..short]),
                    Err(malformed(frame_type)),
                    "{frame:?} cut to {short}"
                ),
            }
        }
    }
}

#[test]
fn ack_ranges_are_read_from_the_largest_down() {
    let token = [0; 16];
    let Frame::Ack(ack) = every_frame(&ACK_RANGES, &token)[2] else {
        unreachable!("the third frame is an ACK");
    };
    let ranges = ack.ranges();
    assert_eq!(ranges.len(), 3);
    assert_eq!(
        ranges.collect::<Vec<_>>(),
        [998..=1000, 988..=996, 978..=983]
    );
    assert_eq!(ack.smallest(), 978);
}

#[test]
fn ack_ranges_that_fall_below_zero_are_malformed() {
    for (frame, frame_type) in [
        // A first range larger than the largest acknowledged.
        ("0205000006", 0x02),
        // A gap below zero: 5..=10, then a gap of 4 would end at -1.
        ("020a0001050400", 0x02),
        // A range below zero: 5..=10, then a gap of 0 to 3, with a length of 4.
        ("020a0001050004", 0x02),
        // The count promises more ranges than follow.
        ("020a0002050000", 0x02),
        // ECN counts missing.
        ("030a0000050102", 0x03),
    ] {
        assert_eq!(parse(&hex(frame)), Err(malformed(frame_type)), "{frame}");
    }
    // The lowest packet number, 0, may be acknowledged.
    let bytes = hex("020a0001050003");
    let (Frame::Ack(ack), 7) = parse(&bytes).unwrap() else {
        panic!("an ACK frame");
    };
    assert_eq!(ack.ranges().collect::<Vec<_>>(), [5..=10, 0..=3]);
}

fn encode_ack(
    room: usize,
    ranges: &[RangeInclusive<u64>],
    ecn: Option<EcnCounts>,
) -> Option<(AckEncoding, Vec<u8>)> {
    let mut output = vec![0u8; room];
    let encoding = AckFrame::encode(&mut output, 25, ranges.iter().cloned(), ecn)?;
    output.truncate(encoding.size);
    Some((encoding, output))
}

#[test]
fn senders_write_the_ranges_that_fit() {
    let ranges = [998..=1000, 990..=996, 980..=985];
    let (encoding, bytes) = encode_ack(64, &ranges, None).unwrap();
    assert_eq!(
        encoding,
        AckEncoding {
            size: bytes.len(),
            range_count: 3
        }
    );
    let Ok((Frame::Ack(ack), size)) = parse(&bytes) else {
        panic!("an ACK frame");
    };
    assert_eq!(size, bytes.len());
    assert_eq!(ack.delay(), 25);
    assert_eq!(ack.ranges().collect::<Vec<_>>(), ranges);
    // Room for the first range and one more: the oldest is left out.
    let (encoding, bytes) = encode_ack(bytes.len() - 1, &ranges, None).unwrap();
    assert_eq!(encoding.range_count, 2);
    let Ok((Frame::Ack(ack), _)) = parse(&bytes) else {
        panic!("an ACK frame");
    };
    assert_eq!(ack.ranges().collect::<Vec<_>>(), ranges[..2]);
    // A range of a one-byte gap and a two-byte length: without room for its length, or its gap, it is left out.
    let ranges = [100..=100, 0..=97];
    let full = encode_ack(64, &ranges, None).unwrap().1;
    for room in [full.len() - 1, full.len() - 3] {
        assert_eq!(encode_ack(room, &ranges, None).unwrap().0.range_count, 1);
    }
    // ECN counts keep their room after the ranges.
    let ecn = EcnCounts {
        ect0: 3,
        ect1: 0,
        ce: 1,
    };
    let full = encode_ack(64, &ranges, Some(ecn)).unwrap().1;
    assert_eq!(
        full.len(),
        encode_ack(64, &ranges, None).unwrap().1.len() + 3
    );
    // Exactly the room the counts need, after the ranges, keeps every range.
    assert_eq!(encode_ack(full.len(), &ranges, Some(ecn)).unwrap().1, full);
    let (encoding, bytes) = encode_ack(full.len() - 1, &ranges, Some(ecn)).unwrap();
    assert_eq!(encoding.range_count, 1);
    let Ok((Frame::Ack(ack), _)) = parse(&bytes) else {
        panic!("an ACK frame");
    };
    assert_eq!(ack.ecn(), Some(ecn));
    assert_eq!(ack.ranges().collect::<Vec<_>>(), [100..=100]);
    // Ranges beyond the limit are left out.
    let many: Vec<_> = (0..100u64)
        .rev()
        .map(|index| index * 3..=index * 3)
        .collect();
    let (encoding, bytes) = encode_ack(1500, &many, None).unwrap();
    assert_eq!(encoding.range_count, ACK_RANGE_COUNT_LIMIT);
    let Ok((Frame::Ack(ack), _)) = parse(&bytes) else {
        panic!("an ACK frame");
    };
    assert_eq!(
        ack.ranges().collect::<Vec<_>>(),
        many[..ACK_RANGE_COUNT_LIMIT]
    );
}

#[test]
fn senders_refuse_inconsistent_ranges() {
    #[allow(clippy::reversed_empty_ranges, reason = "empty ranges are refused")]
    let cases: [&[RangeInclusive<u64>]; 6] = [
        &[],
        &[5..=4],
        &[10..=12, 8..=9],
        &[10..=12, 7..=11],
        &[10..=12, 7..=6],
        &[1 << 62..=1 << 62],
    ];
    for ranges in cases {
        assert_eq!(encode_ack(64, ranges, None), None, "{ranges:?}");
    }
    // Every field and count that does not fit, and ECN counts out of range.
    let ranges = [998..=1000, 990..=996];
    let size = encode_ack(64, &ranges, None).unwrap().0.size;
    for room in 0..size - 2 {
        assert_eq!(encode_ack(room, &ranges, None), None, "{room}");
    }
    for ecn in [
        EcnCounts {
            ect0: 1 << 62,
            ..EcnCounts::default()
        },
        EcnCounts {
            ect1: 1 << 62,
            ..EcnCounts::default()
        },
        EcnCounts {
            ce: 1 << 62,
            ..EcnCounts::default()
        },
    ] {
        assert_eq!(encode_ack(64, &ranges, Some(ecn)), None);
    }
    let mut output = [0u8; 64];
    assert_eq!(AckFrame::encode(&mut output, 1 << 62, [0..=0], None), None);
}

#[test]
fn stream_headers_precede_data_copied_after_them() {
    for (header, expected) in [
        (
            StreamHeader {
                stream_id: 4,
                offset: 0,
                size: None,
                fin: false,
            },
            "0804",
        ),
        (
            StreamHeader {
                stream_id: 4,
                offset: 0,
                size: Some(5),
                fin: true,
            },
            "0b0405",
        ),
        (
            StreamHeader {
                stream_id: 1 << 10,
                offset: 1 << 20,
                size: Some(5),
                fin: false,
            },
            "0e44008010000005",
        ),
        (
            StreamHeader {
                stream_id: 1,
                offset: 7,
                size: None,
                fin: true,
            },
            "0d0107",
        ),
    ] {
        let mut output = [0u8; 32];
        let size = header.encode(&mut output).unwrap();
        assert_eq!(output[..size], hex(expected), "{header:?}");
        assert_eq!(header.encoded_size(), size);
        for short in 0..size {
            assert_eq!(header.encode(&mut output[..short]), None);
        }
        let data = b"hello";
        let mut packet = output[..size].to_vec();
        packet.extend_from_slice(data);
        let Ok((Frame::Stream(stream), read)) = parse(&packet) else {
            panic!("a STREAM frame");
        };
        assert_eq!(read, packet.len());
        assert_eq!(
            (stream.stream_id, stream.offset, stream.data, stream.fin),
            (header.stream_id, header.offset, &data[..], header.fin)
        );
    }
    let mut output = [0u8; 32];
    for header in [
        StreamHeader {
            stream_id: 0,
            offset: (1 << 62) - 4,
            size: Some(4),
            fin: false,
        },
        StreamHeader {
            stream_id: 0,
            offset: 1 << 62,
            size: None,
            fin: false,
        },
        StreamHeader {
            stream_id: 0,
            offset: u64::MAX,
            size: Some(1),
            fin: false,
        },
        StreamHeader {
            stream_id: 1 << 62,
            offset: 0,
            size: None,
            fin: false,
        },
    ] {
        assert_eq!(header.encode(&mut output), None, "{header:?}");
    }
    let ends_at_the_limit = StreamHeader {
        stream_id: 0,
        offset: (1 << 62) - 4,
        size: Some(3),
        fin: true,
    };
    assert!(ends_at_the_limit.encode(&mut output).is_some());
    // A frame written whole is refused past the limit too.
    let data = [0u8; 4];
    let stream = |offset| {
        Frame::Stream(StreamFrame {
            stream_id: 0,
            offset,
            data: &data,
            fin: false,
        })
    };
    assert_eq!(stream((1 << 62) - 4).encode(&mut output), None);
    assert_eq!(stream(u64::MAX).encode(&mut output), None);
}

#[test]
fn refuses_inconsistent_frames() {
    for (frame, frame_type) in [
        // STREAM and CRYPTO data ending past 2^62 − 1.
        ("0c00ffffffffffffffff00", 0x0c),
        ("0e00fffffffffffffffe02aabb", 0x0e),
        ("06ffffffffffffffff01aa", 0x06),
        // An empty NEW_TOKEN.
        ("0700", 0x07),
        // MAX_STREAMS and STREAMS_BLOCKED beyond 2^60.
        ("12d000000000000001", 0x12),
        ("17d000000000000001", 0x17),
        // NEW_CONNECTION_ID with an identifier of 0 or 21 bytes, retiring past itself, or truncated.
        ("18010000", 0x18),
        ("18010015", 0x18),
        ("18010201aa", 0x18),
        ("1801", 0x18),
        ("180100", 0x18),
        // Bytes running past the frame.
        ("310501", 0x31),
        ("1d0005aabb", 0x1d),
    ] {
        assert_eq!(parse(&hex(frame)), Err(malformed(frame_type)), "{frame}");
    }
    // A STREAM frame without a length takes the rest, and may end exactly at the limit.
    let bytes = hex("0c00fffffffffffffffeaa");
    let (frame, _) = parse(&bytes).unwrap();
    assert_eq!(
        frame,
        Frame::Stream(StreamFrame {
            stream_id: 0,
            offset: (1 << 62) - 2,
            data: &[0xaa],
            fin: false
        })
    );
    // So may CRYPTO data.
    let bytes = hex("06fffffffffffffffe01aa");
    assert_eq!(
        parse(&bytes).unwrap().0,
        Frame::Crypto {
            offset: (1 << 62) - 2,
            data: &[0xaa]
        }
    );
    let datagram = hex("30aabb");
    let (frame, _) = parse(&datagram).unwrap();
    assert_eq!(
        frame,
        Frame::Datagram {
            data: &[0xaa, 0xbb]
        }
    );
    // Writing refuses what reading would, and values beyond 2^62 − 1.
    let token = [0; 16];
    let mut output = [0u8; 512];
    let new_connection_id = |sequence, retire_prior_to, connection_id| Frame::NewConnectionId {
        sequence,
        retire_prior_to,
        connection_id,
        reset_token: &token,
    };
    for frame in [
        new_connection_id(0, 0, &[]),
        new_connection_id(0, 0, &[0; 21]),
        new_connection_id(0, 0, &[0; 256]),
        new_connection_id(1, 2, &[0; 8]),
        Frame::Padding { size: 0 },
        Frame::NewToken { token: &[] },
        Frame::MaxStreams {
            bidirectional: true,
            maximum: (1 << 60) + 1,
        },
        Frame::StreamsBlocked {
            bidirectional: false,
            limit: (1 << 60) + 1,
        },
        Frame::Crypto {
            offset: (1 << 62) - 1,
            data: &[0xaa],
        },
        Frame::Crypto {
            offset: u64::MAX,
            data: &[0xaa],
        },
    ] {
        assert_eq!(frame.encode(&mut output), None, "{frame:?}");
    }
    // At their limits, they are written.
    for frame in [
        new_connection_id(2, 2, &[0; 1]),
        new_connection_id(2, 2, &[0; 20]),
        Frame::MaxStreams {
            bidirectional: true,
            maximum: 1 << 60,
        },
        Frame::StreamsBlocked {
            bidirectional: false,
            limit: 1 << 60,
        },
        Frame::Crypto {
            offset: (1 << 62) - 2,
            data: &[0xaa],
        },
    ] {
        let size = frame.encode(&mut output).unwrap();
        assert_eq!(parse(&output[..size]), Ok((frame, size)));
    }
    assert_eq!(
        Frame::MaxData { maximum: 1 << 62 }.encode(&mut output),
        None
    );
    assert_eq!(Frame::MaxData { maximum: 1 << 62 }.encoded_size(), 9);
}

#[test]
fn refuses_unknown_and_non_minimal_types() {
    assert_eq!(
        parse(&hex("1f")),
        Err(FrameError {
            frame_type: 0x1f,
            kind: FrameErrorKind::UnknownType
        })
    );
    assert_eq!(
        parse(&hex("40af00")),
        Err(FrameError {
            frame_type: 0xaf,
            kind: FrameErrorKind::UnknownType
        })
    );
    let non_minimal = parse(&hex("4001")).unwrap_err();
    assert_eq!(
        non_minimal,
        FrameError {
            frame_type: 1,
            kind: FrameErrorKind::NonMinimalType
        }
    );
    assert_eq!(non_minimal.code(), TransportErrorCode::PROTOCOL_VIOLATION);
    // A type cut short reports type 0, as CONNECTION_CLOSE does for an unknown one.
    assert_eq!(parse(&hex("40")), Err(malformed(0)));
    assert_eq!(parse(&[]), Err(malformed(0)));
    assert_eq!(
        malformed(6).code(),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
    assert_eq!(
        parse(&hex("1f")).unwrap_err().code(),
        TransportErrorCode::FRAME_ENCODING_ERROR
    );
    for (error, text) in [
        (malformed(0x18), "malformed frame 0x18"),
        (
            FrameError {
                frame_type: 0x1f,
                kind: FrameErrorKind::UnknownType,
            },
            "unknown frame type 0x1f",
        ),
        (non_minimal, "frame type not in its shortest encoding 0x1"),
    ] {
        assert_eq!(format!("{error}"), text);
    }
}

#[test]
fn frames_end_after_an_error() {
    let payload = hex("011f01");
    let mut frames = Frames::new(&payload);
    assert_eq!(frames.next(), Some(Ok(Frame::Ping)));
    assert!(matches!(frames.next(), Some(Err(_))));
    assert_eq!(frames.clone().next(), None);
    assert_eq!(Frames::new(&[]).next(), None);
}

/// RFC 9000 §12.4, Table 3, and RFC 9221 §4.
#[test]
fn frames_are_allowed_in_the_packets_the_tables_list() {
    use PacketKind::{Handshake, Initial, OneRtt, ZeroRtt};
    let token = [0; 16];
    let frames = every_frame(&ACK_RANGES, &token);
    let allowed = |frame: &Frame<'_>| {
        [Initial, ZeroRtt, Handshake, OneRtt]
            .map(|kind| if frame.is_allowed_in(kind) { '1' } else { '_' })
            .iter()
            .collect::<std::string::String>()
    };
    let table: Vec<_> = frames
        .iter()
        .map(|frame| (frame.frame_type(), allowed(frame)))
        .collect();
    // In the order Initial, 0-RTT, Handshake, 1-RTT.
    let expected: [(u64, &str); 26] = [
        (0x00, "1111"),
        (0x01, "1111"),
        (0x02, "1_11"),
        (0x03, "1_11"),
        (0x04, "_1_1"),
        (0x05, "_1_1"),
        (0x06, "1_11"),
        (0x07, "___1"),
        (0x0b, "_1_1"),
        (0x0e, "_1_1"),
        (0x10, "_1_1"),
        (0x11, "_1_1"),
        (0x12, "_1_1"),
        (0x13, "_1_1"),
        (0x14, "_1_1"),
        (0x15, "_1_1"),
        (0x16, "_1_1"),
        (0x17, "_1_1"),
        (0x18, "_1_1"),
        (0x19, "_1_1"),
        (0x1a, "_1_1"),
        (0x1b, "___1"),
        (0x1c, "1111"),
        (0x1d, "_1_1"),
        (0x1e, "___1"),
        (0x31, "_1_1"),
    ];
    assert_eq!(
        table,
        expected.map(|(frame_type, allowed)| (frame_type, allowed.into()))
    );
    let eliciting: Vec<_> = frames
        .iter()
        .filter(|frame| !frame.is_ack_eliciting())
        .map(Frame::frame_type)
        .collect();
    assert_eq!(eliciting, [0x00, 0x02, 0x03, 0x1c, 0x1d]);
}

#[test]
fn transport_error_codes() {
    assert_eq!(format!("{}", TransportErrorCode::NO_ERROR), "NO_ERROR");
    assert_eq!(
        format!("{}", TransportErrorCode::VERSION_NEGOTIATION_ERROR),
        "VERSION_NEGOTIATION_ERROR"
    );
    assert_eq!(
        format!("{}", TransportErrorCode::crypto(40)),
        "CRYPTO_ERROR(40)"
    );
    assert_eq!(format!("{}", TransportErrorCode(0x12)), "0x12");
    assert_eq!(format!("{}", TransportErrorCode(1 << 40)), "0x10000000000");
    assert_eq!(TransportErrorCode::crypto(0x28).alert(), Some(0x28));
    assert_eq!(TransportErrorCode::crypto(0x28), TransportErrorCode(0x128));
    assert_eq!(TransportErrorCode::PROTOCOL_VIOLATION.alert(), None);
    assert_eq!(TransportErrorCode(0x200).alert(), None);
}
