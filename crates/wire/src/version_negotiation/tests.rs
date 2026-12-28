// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{VersionNegotiation, VersionNegotiationError};
use crate::{Header, LongHeader, Version};
use std::{format, vec, vec::Vec};

fn parse_long(packet: &[u8]) -> LongHeader<'_> {
    match Header::parse(packet, |_| None) {
        Ok(Header::Long(header)) => header,
        other => panic!("not a long header: {other:?}"),
    }
}

#[test]
fn answers_with_the_identifiers_swapped() {
    let mut initial = vec![0xc0, 0, 0, 0, 0x2a, 3, 1, 2, 3, 2, 8, 9];
    initial.resize(1200, 0);
    let received = parse_long(&initial);
    let versions = [Version::V1, Version::V2, Version::reserved(0x1020_3040)];
    let mut output = [0u8; 64];
    let size =
        VersionNegotiation::encode_answer(&mut output, &received, &versions, 0x40 | 0x15).unwrap();
    assert_eq!(size, VersionNegotiation::size(2, 3, 3));
    assert_eq!(
        &output[..size],
        [
            0xd5, 0, 0, 0, 0, 2, 8, 9, 3, 1, 2, 3, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf, 0x1a, 0x2a,
            0x3a, 0x4a
        ]
    );
    let answer = VersionNegotiation::parse(parse_long(&output[..size])).unwrap();
    assert_eq!(answer.destination(), [8, 9]);
    assert_eq!(answer.source(), [1, 2, 3]);
    assert_eq!(answer.versions().len(), 3);
    assert_eq!(answer.versions().collect::<Vec<_>>(), versions);
}

#[test]
fn refuses_what_it_cannot_write() {
    let mut output = [0xaau8; 300];
    assert_eq!(
        VersionNegotiation::encode(&mut output[..14], &[1; 3], &[2; 3], &[Version::V1], 0),
        None
    );
    assert_eq!(
        VersionNegotiation::encode(&mut output, &[1; 256], &[], &[], 0),
        None
    );
    assert_eq!(
        VersionNegotiation::encode(&mut output, &[], &[1; 256], &[], 0),
        None
    );
    assert!(
        output.iter().all(|&byte| byte == 0xaa),
        "nothing is written"
    );
    assert_eq!(
        VersionNegotiation::encode(&mut output[..17], &[1; 3], &[2; 3], &[Version::V1], 0),
        Some(17)
    );
}

/// RFC 8999 §6: an endpoint must ignore a Version Negotiation packet without versions, so none is written or read.
#[test]
fn an_empty_list_is_refused() {
    let mut output = [0xaau8; 11];
    assert_eq!(
        VersionNegotiation::encode(&mut output, &[], &[], &[], 0x40),
        None
    );
    assert!(
        output.iter().all(|&byte| byte == 0xaa),
        "nothing is written"
    );
    let empty = [0x80, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        VersionNegotiation::parse(parse_long(&empty)),
        Err(VersionNegotiationError::NoVersions)
    );
    assert_eq!(
        format!("{}", VersionNegotiationError::NoVersions),
        "Version Negotiation lists no versions"
    );
}

#[test]
fn parse_refuses_other_versions_and_partial_lists() {
    let other = [0xc0, 0, 0, 0, 1, 0, 0];
    assert_eq!(
        VersionNegotiation::parse(parse_long(&other)),
        Err(VersionNegotiationError::OtherVersion)
    );
    let partial = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff];
    assert_eq!(
        VersionNegotiation::parse(parse_long(&partial)),
        Err(VersionNegotiationError::PartialVersion)
    );
    assert_eq!(
        format!("{}", VersionNegotiationError::OtherVersion),
        "not a Version Negotiation packet"
    );
    assert_eq!(
        format!("{}", VersionNegotiationError::PartialVersion),
        "Version Negotiation list ends within a version"
    );
}
