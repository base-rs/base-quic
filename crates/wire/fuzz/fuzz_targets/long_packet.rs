// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Walks the coalesced packets of arbitrary datagrams, comparing each version 1 or 2 long header's token, packet bounds and integrity tag with a byte-by-byte reference model of RFC 9000 §17.2, and checking that what a sender writes for the same fields reads back, Retry packets included.

#![no_main]

use base_quic_wire::{
    ConnectionId, Header, LongHeaderFields, LongPacket, LongPacketError, LongPacketType,
    RETRY_INTEGRITY_TAG_SIZE, RetryFields, Version,
};
use libfuzzer_sys::fuzz_target;

/// A variable-length integer at the start of `input`, read without the crate's decoder.
fn integer(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let size = 1 << (first >> 6);
    let bytes = input.get(..size)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, &byte| {
            value << 8 | u64::from(byte)
        });
    Some((value, size))
}

/// What the model reads: the type, the token's range, where protection starts and the packet's size.
#[derive(Debug, PartialEq)]
struct Model {
    packet_type: LongPacketType,
    token: (usize, usize),
    protected_at: usize,
    size: usize,
}

fn model(packet: &[u8]) -> Result<Model, LongPacketError> {
    let first = packet[0];
    let version = u32::from_be_bytes(packet[1..5].try_into().unwrap());
    let bits = first >> 4 & 0b11;
    let packet_type = match (version, bits) {
        (1, 0) | (0x6b33_43cf, 1) => LongPacketType::Initial,
        (1, 1) | (0x6b33_43cf, 2) => LongPacketType::ZeroRtt,
        (1, 2) | (0x6b33_43cf, 3) => LongPacketType::Handshake,
        (1, 3) | (0x6b33_43cf, 0) => LongPacketType::Retry,
        _ => return Err(LongPacketError::UnsupportedVersion),
    };
    let destination_size = usize::from(packet[5]);
    let source_size = usize::from(packet[6 + destination_size]);
    if destination_size > 20 || source_size > 20 {
        return Err(LongPacketError::ConnectionIdTooLong);
    }
    let mut at = 7 + destination_size + source_size;
    if packet_type == LongPacketType::Retry {
        if packet.len() < at + 16 {
            return Err(LongPacketError::Truncated);
        }
        if packet.len() == at + 16 {
            return Err(LongPacketError::EmptyRetryToken);
        }
        let protected_at = packet.len() - 16;
        return Ok(Model {
            packet_type,
            token: (at, protected_at),
            protected_at,
            size: packet.len(),
        });
    }
    let mut token = (at, at);
    if packet_type == LongPacketType::Initial {
        let (size, field) = integer(&packet[at..]).ok_or(LongPacketError::Truncated)?;
        at += field;
        if size > (packet.len() - at) as u64 {
            return Err(LongPacketError::Truncated);
        }
        token = (at, at + size as usize);
        at = token.1;
    }
    let (length, field) = integer(&packet[at..]).ok_or(LongPacketError::Truncated)?;
    at += field;
    // Header protection samples 16 bytes, 4 after the packet number starts (RFC 9001 §5.4.2).
    if length < 4 + 16 {
        return Err(LongPacketError::TooShort);
    }
    if length > (packet.len() - at) as u64 {
        return Err(LongPacketError::Truncated);
    }
    Ok(Model {
        packet_type,
        token,
        protected_at: at,
        size: at + length as usize,
    })
}

/// Writes a Retry's fields again, with its token and tag, and checks they read back alike, the fixed bit set.
fn rewrite_retry(packet: &LongPacket<'_>) {
    let first = packet.header().first_octet();
    let fields = RetryFields {
        version: packet.version(),
        destination: packet.header().destination(),
        source: packet.header().source(),
        unused_bits: first & 0x0f,
    };
    let mut output = vec![0; packet.packet().len()];
    let size = fields.encode(&mut output).unwrap();
    assert_eq!(
        size,
        packet.packet().len() - packet.token().len() - RETRY_INTEGRITY_TAG_SIZE
    );
    output[size..].copy_from_slice(&packet.packet()[size..]);
    let Ok(Header::Long(header)) = Header::parse(&output, |_| None) else {
        panic!("a written Retry reads as long");
    };
    let written = LongPacket::parse(header).unwrap();
    assert_eq!(written.header().first_octet(), first | 0x40);
    assert_eq!(output[1..], packet.packet()[1..]);
    assert_eq!(written.token(), packet.token());
}

/// Writes the fields of `packet` again, with its Length, and checks they read back alike.
fn rewrite(packet: &LongPacket<'_>) {
    if packet.packet_type() == LongPacketType::Retry {
        return rewrite_retry(packet);
    }
    let first = packet.header().first_octet();
    let fields = LongHeaderFields {
        version: packet.version(),
        packet_type: packet.packet_type(),
        destination: packet.header().destination(),
        source: packet.header().source(),
        token: packet.token(),
        packet_number_size: usize::from(first & 0b11) + 1,
        fixed_bit: packet.has_fixed_bit(),
    };
    let length = packet.packet().len() - packet.packet_number_offset();
    let mut output = [0u8; 1500];
    let layout = fields
        .encode(&mut output)
        .expect("the fields of a parsed packet other than Retry are written");
    let size = layout.packet_number_offset() + length;
    if layout.set_length(&mut output, length).is_none() || size > output.len() {
        assert!(length > 16383 || size > output.len());
        return;
    }
    // A sample within the packet, as parsing guaranteed.
    assert!(packet.packet_number_offset() + 4 + 16 <= packet.packet().len());
    let Ok(Header::Long(header)) = Header::parse(&output[..size], |_| None) else {
        panic!("a written header reads as long");
    };
    let written = LongPacket::parse(header).unwrap();
    assert_eq!(written.header().first_octet(), first & !0x0c);
    assert_eq!(
        (
            written.packet_type(),
            written.version(),
            written.header().destination(),
            written.header().source(),
            written.token(),
            written.packet().len(),
        ),
        (
            fields.packet_type,
            fields.version,
            fields.destination,
            fields.source,
            fields.token,
            size,
        )
    );
}

fuzz_target!(|datagram: &[u8]| {
    let mut rest = datagram;
    while let Ok(Header::Long(header)) = Header::parse(rest, |_| None) {
        let version = header.version();
        let parsed = LongPacket::parse(header);
        if version != Version::V1 && version != Version::V2 {
            assert_eq!(parsed, Err(LongPacketError::UnsupportedVersion));
            return;
        }
        match (parsed, model(rest)) {
            (Ok(packet), Ok(expected)) => {
                assert_eq!(packet.packet_type(), expected.packet_type);
                assert_eq!(packet.token(), &rest[expected.token.0..expected.token.1]);
                assert_eq!(packet.packet_number_offset(), expected.protected_at);
                assert_eq!(packet.packet(), &rest[..expected.size]);
                assert_eq!(packet.rest(), &rest[expected.size..]);
                assert!(packet.header().destination().len() <= ConnectionId::SIZE_LIMIT);
                let tag = packet.integrity_tag();
                if expected.packet_type == LongPacketType::Retry {
                    assert_eq!(
                        tag.unwrap()[..],
                        rest[rest.len() - RETRY_INTEGRITY_TAG_SIZE..]
                    );
                } else {
                    assert_eq!(tag, None);
                }
                rewrite(&packet);
                rest = packet.rest();
            }
            (Err(error), Err(expected)) => {
                assert_eq!(error, expected);
                return;
            }
            (parsed, expected) => panic!("parsed {parsed:?}, the model {expected:?}"),
        }
    }
});
