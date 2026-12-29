// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    LongHeaderFields, LongPacket, LongPacketError, RETRY_INTEGRITY_TAG_SIZE, RetryFields,
    ShortHeaderFields,
};
use crate::{ConnectionId, Header, LongPacketType, Version};
use std::{format, vec, vec::Vec};

fn hex(text: &str) -> Vec<u8> {
    let text: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    text.chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn parse(packet: &[u8]) -> Result<LongPacket<'_>, LongPacketError> {
    let Ok(Header::Long(header)) = Header::parse(packet, |_| None) else {
        panic!("a long header");
    };
    LongPacket::parse(header)
}

/// RFC 9001 Appendix A.3: the server's Initial, protected, in full.
const SERVER_INITIAL: &str = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee";

#[test]
fn reads_the_server_initial_vector() {
    let packet = hex(SERVER_INITIAL);
    let initial = parse(&packet).unwrap();
    assert_eq!(initial.packet_type(), LongPacketType::Initial);
    assert_eq!(initial.version(), Version::V1);
    assert!(initial.has_fixed_bit());
    assert_eq!(initial.header().destination(), b"");
    assert_eq!(initial.header().source(), hex("f067a5502a4262b5"));
    assert_eq!(initial.token(), b"");
    // The Length field, 0x4075, covers the packet number and payload: 117 bytes after the 18 of the header.
    assert_eq!(initial.packet_number_offset(), 18);
    assert_eq!(initial.packet().len(), 18 + 117);
    assert_eq!(initial.packet(), &packet[..]);
    assert_eq!(initial.rest(), b"");
    assert_eq!(initial.integrity_tag(), None);
}

/// RFC 9001 Appendix A.2 and RFC 9369 Appendix A.2: the client's Initials, of versions 1 and 2, up to the protected packet number, with a payload of the length they state; then a coalesced packet after one.
#[test]
fn reads_the_client_initial_vectors_and_coalesced_packets() {
    for (version, header) in [
        (Version::V1, "c000000001088394c8f03e5157080000449e"),
        (Version::V2, "d76b3343cf088394c8f03e5157080000449e"),
    ] {
        let mut datagram = hex(header);
        datagram.resize(datagram.len() + 0x049e, 0x5a);
        // A Handshake packet coalesced after it.
        let handshake = LongHeaderFields {
            version,
            packet_type: LongPacketType::Handshake,
            destination: &hex("8394c8f03e515708"),
            source: b"",
            token: b"",
            packet_number_size: 2,
            fixed_bit: true,
        };
        let mut second = [0u8; 64];
        let layout = handshake.encode(&mut second).unwrap();
        layout.set_length(&mut second, 30).unwrap();
        let second = &second[..layout.packet_number_offset() + 30];
        datagram.extend_from_slice(second);

        let initial = parse(&datagram).unwrap();
        assert_eq!(initial.packet_type(), LongPacketType::Initial);
        assert_eq!(initial.version(), version);
        assert_eq!(initial.header().destination(), hex("8394c8f03e515708"));
        assert_eq!(initial.token(), b"");
        assert_eq!(initial.packet_number_offset(), 18);
        assert_eq!(initial.packet().len(), 1200);
        assert_eq!(initial.rest(), second);
        let next = parse(initial.rest()).unwrap();
        assert_eq!(next.packet_type(), LongPacketType::Handshake);
        assert_eq!(next.packet(), second);
        assert_eq!(next.rest(), b"");
    }
}

/// RFC 9001 Appendix A.4 and RFC 9369 Appendix A.4: Retry packets of versions 1 and 2.
#[test]
fn reads_the_retry_vectors() {
    for (version, packet, tag) in [
        (
            Version::V1,
            "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
            "04a265ba2eff4d829058fb3f0f2496ba",
        ),
        (
            Version::V2,
            "cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6",
            "c8646ce8bfe33952d955543665dcc7b6",
        ),
    ] {
        let packet = hex(packet);
        let retry = parse(&packet).unwrap();
        assert_eq!(retry.packet_type(), LongPacketType::Retry);
        assert_eq!(retry.version(), version);
        assert_eq!(retry.header().source(), hex("f067a5502a4262b5"));
        assert_eq!(retry.token(), b"token");
        assert_eq!(
            retry.integrity_tag().map(|tag| tag.to_vec()),
            Some(hex(tag))
        );
        assert_eq!(
            retry.packet_number_offset(),
            packet.len() - RETRY_INTEGRITY_TAG_SIZE
        );
        assert_eq!(retry.packet(), &packet[..]);
        assert_eq!(retry.rest(), b"");
    }
}

#[test]
fn bounds_and_refusals() {
    // A Retry packet without a token, and one shorter than its tag.
    let mut retry = hex("ff000000010008f067a5502a4262b5");
    retry.extend_from_slice(&[0; RETRY_INTEGRITY_TAG_SIZE]);
    assert_eq!(parse(&retry), Err(LongPacketError::EmptyRetryToken));
    assert_eq!(
        parse(&retry[..retry.len() - 1]),
        Err(LongPacketError::Truncated)
    );
    // Lengths and tokens past the datagram.
    let initial = hex("c000000001088394c8f03e5157080000449e");
    assert_eq!(parse(&initial), Err(LongPacketError::Truncated));
    assert_eq!(
        parse(&initial[..16]),
        Err(LongPacketError::Truncated),
        "no Length"
    );
    let token = hex("c000000001000005aabbcc");
    assert_eq!(
        parse(&token),
        Err(LongPacketError::Truncated),
        "token of 5 in 3"
    );
    assert_eq!(
        parse(&hex("c000000001000040")),
        Err(LongPacketError::Truncated),
        "partial token length"
    );
    let mut huge = hex("e0000000010000");
    huge.extend_from_slice(&[0xff; 8]);
    assert_eq!(
        parse(&huge),
        Err(LongPacketError::Truncated),
        "a Length beyond any datagram"
    );
    // A token, and a Handshake packet, which has none.
    let mut with_token = hex("c000000001000003aabbcc14");
    with_token.extend_from_slice(&[0x77; 20]);
    let packet = parse(&with_token).unwrap();
    assert_eq!(packet.token(), [0xaa, 0xbb, 0xcc]);
    assert_eq!(packet.packet_number_offset(), 12);
    let mut handshake = hex("e000000001000014");
    handshake.extend_from_slice(&[0; 20]);
    let handshake = parse(&handshake).unwrap();
    assert_eq!(handshake.packet_type(), LongPacketType::Handshake);
    assert_eq!(handshake.token(), b"");
    assert_eq!(handshake.packet().len(), 28);
    // A Length too short for header protection's sample, 4 bytes after the packet number starts and 16 long, even with the bytes present.
    for length in [0u8, 1, 19] {
        let mut short = hex("e0000000010000");
        short.push(length);
        short.extend_from_slice(&[0; 32]);
        assert_eq!(parse(&short), Err(LongPacketError::TooShort), "{length}");
    }
    // 0-RTT, with the fixed bit cleared as `grease_quic_bit` allows.
    let mut zero_rtt = hex("9000000001000014");
    zero_rtt.extend_from_slice(&[0xff; 20]);
    let zero_rtt = parse(&zero_rtt).unwrap();
    assert_eq!(zero_rtt.packet_type(), LongPacketType::ZeroRtt);
    assert!(!zero_rtt.has_fixed_bit());
    // Other versions, and identifiers longer than versions 1 and 2 allow.
    assert_eq!(
        parse(&hex("c0000000020000")),
        Err(LongPacketError::UnsupportedVersion)
    );
    for (destination, source) in [(21, 0), (0, 21)] {
        let mut long = vec![0xc0, 0, 0, 0, 1, destination];
        long.resize(6 + destination as usize, 0);
        long.push(source);
        long.resize(long.len() + source as usize, 0);
        long.extend_from_slice(&[0, 0]);
        assert_eq!(parse(&long), Err(LongPacketError::ConnectionIdTooLong));
    }
    for (error, text) in [
        (
            LongPacketError::UnsupportedVersion,
            "not a version 1 or 2 packet",
        ),
        (
            LongPacketError::ConnectionIdTooLong,
            "connection identifier longer than 20 bytes",
        ),
        (
            LongPacketError::Truncated,
            "packet ends before its stated fields",
        ),
        (
            LongPacketError::TooShort,
            "packet too short for header protection's sample",
        ),
        (
            LongPacketError::EmptyRetryToken,
            "Retry packet without a token",
        ),
    ] {
        assert_eq!(format!("{error}"), text);
    }
}

/// What a sender writes reads back, for every version, type and packet number size, with the reserved bits zero.
#[test]
fn written_headers_read_back() {
    let destination = hex("8394c8f03e515708");
    let source = hex("f067a5502a4262b5");
    for version in [Version::V1, Version::V2] {
        for packet_type in [
            LongPacketType::Initial,
            LongPacketType::ZeroRtt,
            LongPacketType::Handshake,
        ] {
            for packet_number_size in 1..=4 {
                let token: &[u8] = if packet_type == LongPacketType::Initial {
                    b"a token"
                } else {
                    b""
                };
                let fields = LongHeaderFields {
                    version,
                    packet_type,
                    destination: &destination,
                    source: &source,
                    token,
                    packet_number_size,
                    fixed_bit: true,
                };
                let mut output = [0u8; 600];
                let layout = fields.encode(&mut output).unwrap();
                assert_eq!(layout.packet_number_size(), packet_number_size);
                assert_eq!(output[0] & 0x0c, 0, "the reserved bits are zero");
                assert_eq!(usize::from(output[0] & 0x03) + 1, packet_number_size);
                let size = layout.packet_number_offset() + 500;
                layout.set_length(&mut output, 500).unwrap();
                let packet = parse(&output[..size]).unwrap();
                assert_eq!(packet.packet_type(), packet_type);
                assert_eq!(packet.version(), version);
                assert!(packet.has_fixed_bit());
                assert_eq!(packet.header().destination(), destination);
                assert_eq!(packet.header().source(), source);
                assert_eq!(packet.token(), token);
                assert_eq!(packet.packet_number_offset(), layout.packet_number_offset());
                assert_eq!(packet.packet().len(), size);
            }
        }
    }
    // The Length field starts as a well-formed zero.
    let mut output = [0xaau8; 64];
    let fields = LongHeaderFields {
        version: Version::V1,
        packet_type: LongPacketType::Handshake,
        destination: b"",
        source: b"",
        token: b"",
        packet_number_size: 1,
        fixed_bit: false,
    };
    let layout = fields.encode(&mut output).unwrap();
    assert_eq!(
        output[..layout.packet_number_offset()],
        hex("a0000000010000 4000")
    );
    assert_eq!(parse(&output[..9]), Err(LongPacketError::TooShort));
}

#[test]
fn writing_refuses_invalid_fields() {
    let base = LongHeaderFields {
        version: Version::V1,
        packet_type: LongPacketType::Initial,
        destination: &[1; 8],
        source: &[2; 8],
        token: b"",
        packet_number_size: 4,
        fixed_bit: true,
    };
    let mut output = [0xaau8; 64];
    let too_long = [0u8; ConnectionId::SIZE_LIMIT + 1];
    let huge_token = vec![0u8; 65536];
    for fields in [
        LongHeaderFields {
            version: Version::NEGOTIATION,
            ..base
        },
        LongHeaderFields {
            packet_type: LongPacketType::Retry,
            ..base
        },
        LongHeaderFields {
            destination: &too_long,
            ..base
        },
        LongHeaderFields {
            source: &too_long,
            ..base
        },
        LongHeaderFields {
            packet_number_size: 0,
            ..base
        },
        LongHeaderFields {
            packet_number_size: 5,
            ..base
        },
        LongHeaderFields {
            packet_type: LongPacketType::Handshake,
            token: b"x",
            ..base
        },
    ] {
        assert_eq!(fields.encode(&mut output), None, "{fields:?}");
    }
    // A token longer than its two-byte field, refused even with room for it.
    let mut room = vec![0u8; 70_000];
    let fields = LongHeaderFields {
        token: &huge_token,
        ..base
    };
    assert_eq!(fields.encode(&mut room), None);
    let largest = vec![0u8; usize::from(u16::MAX)];
    let fields = LongHeaderFields {
        token: &largest,
        ..base
    };
    assert!(fields.encode(&mut room).is_some());
    // Too short for the header, and a Length beyond two bytes or past the header.
    assert_eq!(base.encode(&mut output[..25]), None);
    assert!(
        output.iter().all(|&byte| byte == 0xaa),
        "nothing is written"
    );
    let layout = base.encode(&mut output).unwrap();
    assert_eq!(layout.set_length(&mut output, 16384), None);
    assert_eq!(
        layout.set_length(&mut output[..layout.packet_number_offset() - 1], 20),
        None
    );
    assert_eq!(layout.set_length(&mut output, 16383), Some(()));
    // A packet too short for header protection's sample needs padding first.
    assert_eq!(layout.set_length(&mut output, 19), None);
    assert_eq!(layout.set_length(&mut output, 20), Some(()));
}

#[test]
fn writes_short_headers() {
    let destination = hex("8394c8f03e515708");
    let mut output = [0xaau8; 16];
    for (spin, key_phase, packet_number_size, fixed_bit, first) in [
        (false, false, 1, true, 0x40),
        (true, false, 2, true, 0x61),
        (false, true, 3, true, 0x46),
        (true, true, 4, false, 0x27),
    ] {
        let fields = ShortHeaderFields {
            destination: &destination,
            spin,
            key_phase,
            packet_number_size,
            fixed_bit,
        };
        assert_eq!(fields.encode(&mut output), Some(9));
        assert_eq!(output[0], first);
        assert_eq!(output[1..9], destination);
        let Ok(Header::Short(header)) = Header::parse(&output, |_| Some(8)) else {
            panic!("a short header");
        };
        assert_eq!(header.spin_bit(), spin);
        assert_eq!(header.destination(), destination);
    }
    let fields = ShortHeaderFields {
        destination: &destination,
        spin: false,
        key_phase: false,
        packet_number_size: 1,
        fixed_bit: true,
    };
    assert_eq!(fields.encode(&mut output[..8]), None);
    assert_eq!(
        ShortHeaderFields {
            packet_number_size: 0,
            ..fields
        }
        .encode(&mut output),
        None
    );
    assert_eq!(
        ShortHeaderFields {
            packet_number_size: 5,
            ..fields
        }
        .encode(&mut output),
        None
    );
    assert_eq!(
        ShortHeaderFields {
            destination: &[0; 21],
            ..fields
        }
        .encode(&mut output),
        None
    );
}

/// The headers of RFC 9001 and RFC 9369's Appendix A.4 Retry packets, which set the unused bits.
#[test]
fn writes_the_retry_vectors_headers() {
    for (version, packet) in [
        (
            Version::V1,
            "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
        ),
        (
            Version::V2,
            "cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6",
        ),
    ] {
        let packet = hex(packet);
        let source = hex("f067a5502a4262b5");
        let fields = RetryFields {
            version,
            destination: b"",
            source: &source,
            unused_bits: 0x0f,
        };
        let mut output = [0xaa; 64];
        assert_eq!(fields.encode(&mut output), Some(15));
        assert_eq!(output[..15], packet[..15]);
        assert_eq!(fields.encode(&mut output[..14]), None, "too short");
        assert_eq!(output[15], 0xaa);
    }
}

#[test]
fn written_retry_headers_read_back() {
    let destination = [3; ConnectionId::SIZE_LIMIT];
    for version in [Version::V1, Version::V2] {
        for (destination, source, unused_bits) in [
            (&destination[..], &[4; 8][..], 0),
            (b"", &[5; 20][..], 0x05),
        ] {
            let fields = RetryFields {
                version,
                destination,
                source,
                unused_bits,
            };
            let mut packet = [0; 128];
            let size = fields.encode(&mut packet).unwrap();
            packet[size..size + 3].copy_from_slice(b"tok");
            let end = size + 3 + RETRY_INTEGRITY_TAG_SIZE;
            let retry = parse(&packet[..end]).unwrap();
            assert_eq!(retry.packet_type(), LongPacketType::Retry);
            assert_eq!(retry.version(), version);
            assert!(retry.has_fixed_bit());
            assert_eq!(retry.header().first_octet() & 0x0f, unused_bits);
            assert_eq!(retry.header().destination(), destination);
            assert_eq!(retry.header().source(), source);
            assert_eq!(retry.token(), b"tok");
        }
    }
}

#[test]
fn writing_a_retry_refuses_invalid_fields() {
    let too_long = [0u8; ConnectionId::SIZE_LIMIT + 1];
    let base = RetryFields {
        version: Version::V1,
        destination: &[1; 8],
        source: &[2; 8],
        unused_bits: 0,
    };
    let mut output = [0xaa; 64];
    for fields in [
        RetryFields {
            version: Version(0x0a0a_0a0a),
            ..base
        },
        RetryFields {
            destination: &too_long,
            ..base
        },
        RetryFields {
            source: &too_long,
            ..base
        },
        RetryFields {
            unused_bits: 0x10,
            ..base
        },
    ] {
        assert_eq!(fields.encode(&mut output), None, "{fields:?}");
    }
    assert_eq!(output, [0xaa; 64]);
}
