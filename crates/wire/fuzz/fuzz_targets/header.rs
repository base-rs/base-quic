// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Parses arbitrary packets, comparing every field with a byte-by-byte reference model of RFC 8999's invariant headers.

#![no_main]

use base_quic_wire::{Header, HeaderError, Version};
use libfuzzer_sys::fuzz_target;

/// The fields the model reads: first octet, version, destination, source, header size, or a short header's destination and size.
#[derive(Debug, PartialEq)]
enum Model<'a> {
    Long(u8, u32, &'a [u8], &'a [u8], usize),
    Short(u8, &'a [u8], usize),
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8], HeaderError> {
    if input.len() < size {
        return Err(HeaderError::Truncated);
    }
    let (taken, rest) = input.split_at(size);
    *input = rest;
    Ok(taken)
}

fn model(packet: &[u8], short_size: Option<usize>) -> Result<Model<'_>, HeaderError> {
    let mut input = packet;
    let first = take(&mut input, 1)?[0];
    if first & 0x80 == 0 {
        let size = short_size.ok_or(HeaderError::UnknownDestinationSize)?;
        let destination = take(&mut input, size)?;
        return Ok(Model::Short(first, destination, 1 + size));
    }
    let version = u32::from_be_bytes(take(&mut input, 4)?.try_into().unwrap());
    let destination_size = take(&mut input, 1)?[0];
    let destination = take(&mut input, usize::from(destination_size))?;
    let source_size = take(&mut input, 1)?[0];
    let source = take(&mut input, usize::from(source_size))?;
    Ok(Model::Long(
        first,
        version,
        destination,
        source,
        packet.len() - input.len(),
    ))
}

fuzz_target!(|input: &[u8]| {
    // The first byte chooses the short-header destination size the receiver reports: none when it is 0xff, otherwise its low five bits.
    let Some((&choice, packet)) = input.split_first() else {
        return;
    };
    let short_size = (choice != 0xff).then_some(usize::from(choice & 0x1f));
    let parsed = Header::parse(packet, |rest| {
        assert_eq!(rest, &packet[1..]);
        short_size
    });
    let expected = model(packet, short_size);
    match (parsed, expected) {
        (Ok(Header::Long(header)), Ok(Model::Long(first, version, destination, source, size))) => {
            assert_eq!(
                (
                    header.first_octet(),
                    header.version(),
                    header.destination(),
                    header.source(),
                    header.header_size()
                ),
                (first, Version(version), destination, source, size)
            );
            assert_eq!(header.remainder(), &packet[size..]);
            assert_eq!(header.packet(), packet);
        }
        (Ok(Header::Short(header)), Ok(Model::Short(first, destination, size))) => {
            assert_eq!(
                (
                    header.first_octet(),
                    header.destination(),
                    header.header_size()
                ),
                (first, destination, size)
            );
            assert_eq!(header.remainder(), &packet[size..]);
        }
        (Err(error), Err(expected)) => assert_eq!(error, expected),
        (parsed, expected) => panic!("parsed {parsed:?}, the model {expected:?}"),
    }
});
