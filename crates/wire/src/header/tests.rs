// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{Header, HeaderError, LongPacketType, MINIMUM_INITIAL_DATAGRAM_SIZE};
use crate::Version;
use std::{format, vec::Vec};

fn long(first: u8, version: Version, destination: &[u8], source: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.push(first);
    packet.extend_from_slice(&version.0.to_be_bytes());
    packet.push(destination.len() as u8);
    packet.extend_from_slice(destination);
    packet.push(source.len() as u8);
    packet.extend_from_slice(source);
    packet.extend_from_slice(rest);
    packet
}

fn never(_: &[u8]) -> Option<usize> {
    panic!("a long header needs no destination size")
}

#[test]
fn parses_long_headers() {
    let destination = [7u8; 20];
    let packet = long(0xc3, Version::V1, &destination, &[1, 2, 3], &[9, 9]);
    let Ok(Header::Long(header)) = Header::parse(&packet, never) else {
        panic!("a long header")
    };
    assert_eq!(header.first_octet(), 0xc3);
    assert_eq!(header.version(), Version::V1);
    assert_eq!(header.destination(), destination);
    assert_eq!(header.source(), [1, 2, 3]);
    assert_eq!(header.header_size(), packet.len() - 2);
    assert_eq!(header.remainder(), [9, 9]);
    assert_eq!(header.packet(), &packet[..]);
    let header = Header::Long(header);
    assert_eq!(header.first_octet(), 0xc3);
    assert_eq!(header.destination(), destination);
}

#[test]
fn reads_identifiers_beyond_version_one_limits() {
    let destination = [3u8; 255];
    let source = [4u8; 255];
    let packet = long(0x80, Version(0x1234_5678), &destination, &source, &[]);
    let Ok(Header::Long(header)) = Header::parse(&packet, never) else {
        panic!("a long header")
    };
    assert_eq!(header.destination(), destination);
    assert_eq!(header.source(), source);
    assert!(header.remainder().is_empty());
    assert_eq!(header.packet_type(), None);
}

#[test]
fn long_headers_truncated_anywhere_are_refused() {
    let packet = long(0xc0, Version::V2, &[1, 2, 3, 4], &[5, 6], &[]);
    for end in 0..packet.len() {
        assert_eq!(
            Header::parse(&packet[..end], never),
            Err(HeaderError::Truncated),
            "{end}"
        );
    }
    assert!(Header::parse(&packet, never).is_ok());
}

#[test]
fn parses_short_headers_with_the_receivers_size() {
    let packet = [0x40, 0x25, 1, 2, 3, 4, 5, 6, 7, 0xee];
    let Ok(Header::Short(header)) = Header::parse(&packet, |rest| {
        assert_eq!(rest, &packet[1..]);
        Some(usize::from(rest[0] >> 5) + 7)
    }) else {
        panic!("a short header")
    };
    assert_eq!(header.first_octet(), 0x40);
    assert_eq!(header.destination(), &packet[1..9]);
    assert_eq!(header.header_size(), 9);
    assert_eq!(header.remainder(), [0xee]);
    assert_eq!(header.packet(), &packet[..]);
    let header = Header::Short(header);
    assert_eq!(header.first_octet(), 0x40);
    assert_eq!(header.destination(), &packet[1..9]);

    let Ok(Header::Short(empty)) = Header::parse(&[0x41], |_| Some(0)) else {
        panic!("a short header")
    };
    assert!(empty.destination().is_empty());
    assert!(empty.remainder().is_empty());
}

#[test]
fn short_headers_need_a_known_size_that_fits() {
    assert_eq!(
        Header::parse(&[0x40, 1, 2], |_| None),
        Err(HeaderError::UnknownDestinationSize)
    );
    assert_eq!(
        Header::parse(&[0x40, 1, 2], |_| Some(3)),
        Err(HeaderError::Truncated)
    );
    assert!(Header::parse(&[0x40, 1, 2], |_| Some(2)).is_ok());
    assert_eq!(Header::parse(&[], never), Err(HeaderError::Truncated));
}

#[test]
fn packet_types_of_versions_one_and_two() {
    let types = [
        LongPacketType::Initial,
        LongPacketType::ZeroRtt,
        LongPacketType::Handshake,
        LongPacketType::Retry,
    ];
    for (bits, expected) in types.into_iter().enumerate() {
        let packet = long(0xc0 | (bits as u8) << 4, Version::V1, &[], &[], &[]);
        let Ok(Header::Long(header)) = Header::parse(&packet, never) else {
            panic!("a long header")
        };
        assert_eq!(header.packet_type(), Some(expected));
    }
    let v2 = [
        LongPacketType::Retry,
        LongPacketType::Initial,
        LongPacketType::ZeroRtt,
        LongPacketType::Handshake,
    ];
    for (bits, expected) in v2.into_iter().enumerate() {
        let packet = long(0xc0 | (bits as u8) << 4, Version::V2, &[], &[], &[]);
        let Ok(Header::Long(header)) = Header::parse(&packet, never) else {
            panic!("a long header")
        };
        assert_eq!(header.packet_type(), Some(expected));
    }
}

#[test]
fn version_negotiation_is_needed_only_for_large_unsupported_packets() {
    let supported = |version: Version| version == Version::V1;
    let padding = [0u8; MINIMUM_INITIAL_DATAGRAM_SIZE];
    let parse = |packet: &[u8], expected: bool| {
        let Ok(Header::Long(header)) = Header::parse(packet, never) else {
            panic!("a long header")
        };
        assert_eq!(header.needs_version_negotiation(supported), expected);
    };
    let unknown = long(0xc0, Version(0x1a2a_3a4a), &[1; 8], &[2; 8], &padding);
    parse(&unknown, true);
    parse(&unknown[..MINIMUM_INITIAL_DATAGRAM_SIZE], true);
    parse(&unknown[..MINIMUM_INITIAL_DATAGRAM_SIZE - 1], false);
    parse(&long(0xc0, Version::V1, &[1; 8], &[2; 8], &padding), false);
    parse(
        &long(0x80, Version::NEGOTIATION, &[1; 8], &[2; 8], &padding),
        false,
    );
}

#[test]
fn errors_describe_themselves() {
    assert_eq!(
        format!("{}", HeaderError::Truncated),
        "packet ends within its header"
    );
    assert_eq!(
        format!("{}", HeaderError::UnknownDestinationSize),
        "unknown destination connection identifier size"
    );
}
