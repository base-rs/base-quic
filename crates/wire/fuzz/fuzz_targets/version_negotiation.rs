// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Parses arbitrary packets as Version Negotiation, and checks that answering any long header and parsing the answer gives back its identifiers, swapped, and the versions listed.

#![no_main]

use base_quic_wire::{Header, Version, VersionNegotiation};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(Header::Long(header)) = Header::parse(input, |_| None) else {
        return;
    };
    if let Ok(negotiation) = VersionNegotiation::parse(header) {
        assert_eq!(header.version(), Version::NEGOTIATION);
        assert_eq!(negotiation.versions().len() * 4, header.remainder().len());
        let listed: Vec<Version> = negotiation.versions().collect();
        assert!(
            listed
                .iter()
                .zip(header.remainder().chunks(4))
                .all(|(version, bytes)| version.0.to_be_bytes() == bytes)
        );
    }
    // List the versions from the first bytes after the header, whatever they hold.
    let mut versions: Vec<Version> = header
        .remainder()
        .as_chunks::<4>()
        .0
        .iter()
        .take(8)
        .map(|&bytes| Version(u32::from_be_bytes(bytes)))
        .collect();
    if versions.is_empty() {
        // A packet without versions is never written.
        let mut output = [0u8; 600];
        assert_eq!(
            VersionNegotiation::encode_answer(&mut output, &header, &versions, 0),
            None
        );
        versions.push(Version::reserved(u32::from(header.first_octet())));
    }
    let mut output = vec![
        0u8;
        VersionNegotiation::size(
            header.source().len(),
            header.destination().len(),
            versions.len()
        )
    ];
    let unused = header.first_octet();
    let short = output.len() - 1;
    assert_eq!(
        VersionNegotiation::encode_answer(&mut output[..short], &header, &versions, unused),
        None
    );
    let size = VersionNegotiation::encode_answer(&mut output, &header, &versions, unused).unwrap();
    assert_eq!(size, output.len());
    let Ok(Header::Long(answer)) = Header::parse(&output, |_| None) else {
        panic!("an answer is a long header");
    };
    assert_eq!(answer.first_octet(), 0x80 | unused);
    let answer = VersionNegotiation::parse(answer).unwrap();
    assert_eq!(
        (answer.destination(), answer.source()),
        (header.source(), header.destination())
    );
    assert_eq!(answer.versions().collect::<Vec<_>>(), versions);
});
