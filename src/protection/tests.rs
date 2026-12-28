// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    PROTECTED_SIZE_LOWER_LIMIT, TAG_SIZE, UnprotectedHeader, open, remove_header_protection, seal,
    tls_version,
};
use crate::tls::{
    CryptoError, DirectionalKeys, HeaderKey, Keys, PacketKey, QuicConnect, QuicHeaderKey,
    QuicPacketKey,
};
use crate::wire::{
    Header, LongHeaderFields, LongPacket, LongPacketType, PacketNumber, ShortHeaderFields, Version,
};
use base_endpoint::tls::{Configuration, Connector, Verification};

mod vectors;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn number(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

/// The client's first destination connection identifier in both appendices.
const CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// The server's source connection identifier in both appendices.
const SERVER_ID: [u8; 8] = [0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5];

/// The size of the client's Initial payload, frames and PADDING (RFC 9001 Appendix A.2).
const CLIENT_FRAMES_SIZE: usize = 1162;

type InitialKeys = Keys<QuicPacketKey, QuicHeaderKey>;

/// The client's Initial keys: `local` protects what the client sends, and `remote` what the server sends, as the server's own keys would.
fn initial_keys(version: Version) -> InitialKeys {
    Connector::new(&Configuration::new().with_verification(Verification::None))
        .unwrap()
        .initial_keys(tls_version(version).unwrap(), &CONNECTION_ID)
        .unwrap()
}

/// An unprotected Initial packet carrying `frames`, with where its packet number starts.
fn initial_packet(
    version: Version,
    destination: &[u8],
    source: &[u8],
    packet_number_size: usize,
    frames: &[u8],
) -> (Vec<u8>, usize) {
    let mut packet = vec![0; 2048];
    let layout = LongHeaderFields {
        version,
        packet_type: LongPacketType::Initial,
        destination,
        source,
        token: &[],
        packet_number_size,
        fixed_bit: true,
    }
    .encode(&mut packet)
    .unwrap();
    let offset = layout.packet_number_offset();
    let size = packet_number_size + frames.len() + TAG_SIZE;
    layout.set_length(&mut packet, size).unwrap();
    packet[offset + packet_number_size..][..frames.len()].copy_from_slice(frames);
    packet.truncate(offset + size);
    (packet, offset)
}

/// Bounds the long-header packet at the start of `datagram`, as a receiver does, and removes its protection, returning its header and plaintext.
fn receive<P: PacketKey, H: HeaderKey>(
    keys: &DirectionalKeys<P, H>,
    largest_received: Option<PacketNumber>,
    datagram: &mut [u8],
) -> Result<(UnprotectedHeader, Vec<u8>), CryptoError> {
    let Ok(Header::Long(header)) = Header::parse(datagram, |_| None) else {
        panic!("a long header")
    };
    let packet = LongPacket::parse(header).unwrap();
    let (offset, size) = (packet.packet_number_offset(), packet.packet().len());
    let packet = &mut datagram[..size];
    let header = remove_header_protection(&keys.header, largest_received, offset, packet)?;
    let plaintext = open(&keys.packet, header, packet)?.to_vec();
    Ok((header, plaintext))
}

fn initial_packets(version: Version, client_packet: &str, server_packet: &str) {
    let keys = initial_keys(version);

    let mut frames = hex(vectors::CLIENT_FRAMES);
    frames.resize(CLIENT_FRAMES_SIZE, 0);
    let (mut packet, offset) = initial_packet(version, &CONNECTION_ID, &[], 4, &frames);
    let mut header = packet[..offset + 4].to_vec();
    header[offset + 3] = 2;
    seal(&keys.local, number(2), offset, &mut packet).unwrap();
    assert_eq!(packet, hex(client_packet));
    // The server opens it with the keys the client sealed it with.
    let (unprotected, plaintext) = receive(&keys.local, None, &mut packet).unwrap();
    assert_eq!(
        (unprotected.first_octet(), unprotected.packet_number()),
        (header[0], number(2))
    );
    assert_eq!(&packet[..unprotected.size()], header);
    assert_eq!(plaintext, frames);

    let frames = hex(vectors::SERVER_FRAMES);
    let (mut packet, offset) = initial_packet(version, &[], &SERVER_ID, 2, &frames);
    let mut header = packet[..offset + 2].to_vec();
    header[offset + 1] = 1;
    seal(&keys.remote, number(1), offset, &mut packet).unwrap();
    assert_eq!(packet, hex(server_packet));
    let (unprotected, plaintext) = receive(&keys.remote, None, &mut packet).unwrap();
    assert_eq!(unprotected.packet_number(), number(1));
    assert_eq!(&packet[..unprotected.size()], header);
    assert_eq!(plaintext, frames);
}

#[test]
fn initial_packets_of_version_1_match_rfc_9001() {
    initial_packets(
        Version::V1,
        vectors::CLIENT_PACKET_1,
        vectors::SERVER_PACKET_1,
    );
}

#[test]
fn initial_packets_of_version_2_match_rfc_9369() {
    initial_packets(
        Version::V2,
        vectors::CLIENT_PACKET_2,
        vectors::SERVER_PACKET_2,
    );
}

/// rustls's keys for a cipher suite the provider's Initial keys don't use.
mod chacha20 {
    use crate::tls::{CryptoError, HeaderKey, PacketKey, SAMPLE_SIZE, TAG_SIZE};
    use base_endpoint::tls::rustls::quic;

    pub struct Packet(pub Box<dyn quic::PacketKey>);

    pub struct Header(pub Box<dyn quic::HeaderProtectionKey>);

    impl PacketKey for Packet {
        fn seal_in_place(
            &self,
            packet_number: u64,
            header: &[u8],
            payload: &mut [u8],
        ) -> Result<(), CryptoError> {
            let (plaintext, tag) = payload.split_at_mut(payload.len() - TAG_SIZE);
            let sealed = self
                .0
                .encrypt_in_place(packet_number, header, plaintext)
                .unwrap();
            tag.copy_from_slice(sealed.as_ref());
            Ok(())
        }

        fn open_in_place<'a>(
            &self,
            packet_number: u64,
            header: &[u8],
            payload: &'a mut [u8],
        ) -> Result<&'a mut [u8], CryptoError> {
            let size = self
                .0
                .decrypt_in_place(packet_number, header, payload)
                .map_err(|_| CryptoError)?
                .len();
            Ok(&mut payload[..size])
        }

        fn confidentiality_limit(&self) -> u64 {
            self.0.confidentiality_limit()
        }

        fn integrity_limit(&self) -> u64 {
            self.0.integrity_limit()
        }
    }

    impl HeaderKey for Header {
        fn mask(&self, sample: &[u8; SAMPLE_SIZE]) -> [u8; 5] {
            // rustls masks as many packet number bytes as the first octet states, so it is given four.
            let mut first = 0x03;
            let mut packet_number = [0; 4];
            self.0
                .encrypt_in_place(sample, &mut first, &mut packet_number)
                .unwrap();
            let [a, b, c, d] = packet_number;
            [first ^ 0x03, a, b, c, d]
        }
    }
}

/// RFC 9001 Appendix A.5: a short-header packet under ChaCha20-Poly1305, with a 3-byte packet number.
#[test]
fn a_chacha20_short_header_packet_matches_rfc_9001() {
    use base_endpoint::tls::rustls::crypto::{
        aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher::{AeadKey, Iv},
    };

    let algorithm = TLS13_CHACHA20_POLY1305_SHA256
        .tls13()
        .unwrap()
        .quic
        .unwrap();
    let key: [u8; 32] = hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
        .try_into()
        .unwrap();
    let header_key: [u8; 32] =
        hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
            .try_into()
            .unwrap();
    let keys = DirectionalKeys {
        packet: chacha20::Packet(algorithm.packet_key(
            AeadKey::from(key),
            Iv::copy(&hex("e0459b3474bdd0e44a41c144")),
        )),
        header: chacha20::Header(algorithm.header_protection_key(AeadKey::from(header_key))),
    };
    assert!(keys.packet.confidentiality_limit() > 0 && keys.packet.integrity_limit() > 0);

    let mut packet = vec![0; 21];
    let offset = ShortHeaderFields {
        destination: &[],
        spin: false,
        key_phase: false,
        packet_number_size: 3,
        fixed_bit: true,
    }
    .encode(&mut packet)
    .unwrap();
    packet[offset + 3] = 0x01;
    seal(&keys, number(654_360_564), offset, &mut packet).unwrap();
    assert_eq!(packet, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));

    let header =
        remove_header_protection(&keys.header, Some(number(654_360_563)), offset, &mut packet)
            .unwrap();
    assert_eq!(
        (header.first_octet(), header.packet_number(), header.size()),
        (0x42, number(654_360_564), 4)
    );
    assert_eq!(open(&keys.packet, header, &mut packet).unwrap(), [0x01]);
}

/// Every packet number size round-trips under long and short headers, in packets of the least size a sample allows. Masking changes only the bits RFC 9001 §5.4.1 names: the four or five low bits of the first octet and the packet number's own bytes, never the ciphertext after it, which then would not authenticate.
#[test]
fn every_packet_number_size_round_trips_in_the_least_packet() {
    let keys = initial_keys(Version::V1);
    for size in 1..=4 {
        for packet_number in [0u64, 1, 0x7f, 0x1234, 0x2345_6789, 0x3fff_ffff_ffff] {
            let frames = vec![0xa5; PROTECTED_SIZE_LOWER_LIMIT - size - TAG_SIZE];
            let (long, long_offset) = initial_packet(Version::V1, &[7; 4], &[], size, &frames);
            let mut short = vec![0; 1 + 4 + PROTECTED_SIZE_LOWER_LIMIT];
            let short_offset = ShortHeaderFields {
                destination: &[9; 4],
                spin: true,
                key_phase: true,
                packet_number_size: size,
                fixed_bit: true,
            }
            .encode(&mut short)
            .unwrap();
            let end = short.len() - TAG_SIZE;
            short[short_offset + size..end].fill(0xa5);
            for (mut packet, offset, bits) in
                [(long, long_offset, 0x0f), (short, short_offset, 0x1f)]
            {
                assert_eq!(packet.len(), offset + PROTECTED_SIZE_LOWER_LIMIT);
                let first = packet[0];
                // Sealing writes the whole packet number over whatever the bytes held.
                packet[offset..offset + size].fill(0xff);
                // The packet as the key alone seals it, before header protection.
                let mut expected = packet.clone();
                expected[offset..offset + size]
                    .copy_from_slice(&packet_number.to_be_bytes()[8 - size..]);
                let (header, payload) = expected.split_at_mut(offset + size);
                keys.local
                    .packet
                    .seal_in_place(packet_number, header, payload)
                    .unwrap();
                seal(&keys.local, number(packet_number), offset, &mut packet).unwrap();
                assert_eq!(packet[0] & !bits, first & !bits);
                assert_eq!(packet[1..offset], expected[1..offset]);
                assert_eq!(packet[offset + size..], expected[offset + size..]);
                let header = remove_header_protection(
                    &keys.local.header,
                    packet_number.checked_sub(1).map(number),
                    offset,
                    &mut packet,
                )
                .unwrap();
                assert_eq!(
                    (header.first_octet(), header.packet_number(), header.size()),
                    (first, number(packet_number), offset + size)
                );
                assert_eq!(
                    packet[offset..offset + size],
                    packet_number.to_be_bytes()[8 - size..]
                );
                assert_eq!(
                    open(&keys.local.packet, header, &mut packet).unwrap(),
                    frames
                );
            }
        }
    }
}

/// A packet with fewer bytes than a sample needs after its packet number, or whose packet number would start at the first octet, is refused before anything is written, by a sender, which must pad it, and by a receiver, which drops it.
#[test]
fn a_packet_too_short_for_its_sample_is_refused_unchanged() {
    let keys = initial_keys(Version::V1);
    let (mut packet, offset) = initial_packet(Version::V1, &[7; 4], &[], 1, &[0; 3]);
    assert_eq!(packet.len(), offset + PROTECTED_SIZE_LOWER_LIMIT);
    packet.pop();
    let unchanged = packet.clone();
    assert_eq!(
        seal(&keys.local, number(5), offset, &mut packet),
        Err(CryptoError)
    );
    assert_eq!(
        remove_header_protection(&keys.local.header, None, offset, &mut packet),
        Err(CryptoError)
    );
    assert_eq!(
        seal(&keys.local, number(5), usize::MAX, &mut packet),
        Err(CryptoError)
    );
    assert_eq!(
        remove_header_protection(&keys.local.header, None, usize::MAX, &mut packet),
        Err(CryptoError)
    );
    assert_eq!(packet, unchanged);
    // Nor may the packet number start at the first octet, in a packet of any size.
    let (mut packet, _) = initial_packet(Version::V1, &[7; 4], &[], 1, &[0; 64]);
    let unchanged = packet.clone();
    assert_eq!(
        seal(&keys.local, number(5), 0, &mut packet),
        Err(CryptoError)
    );
    assert_eq!(
        remove_header_protection(&keys.local.header, None, 0, &mut packet),
        Err(CryptoError)
    );
    assert_eq!(packet, unchanged);
}

/// A payload over the key's limit is refused by the key.
#[test]
fn a_payload_over_the_keys_limit_is_refused() {
    let keys = initial_keys(Version::V1);
    let mut packet = vec![0xc0; 70_000];
    assert_eq!(
        seal(&keys.local, number(5), 20, &mut packet),
        Err(CryptoError)
    );
}

/// A changed packet does not authenticate, and a header that does not fit the packet given is refused.
#[test]
fn opening_refuses_a_changed_packet_and_a_header_larger_than_the_packet() {
    let keys = initial_keys(Version::V1);
    let (mut packet, offset) = initial_packet(Version::V1, &[7; 4], &[], 2, &[0x01; 40]);
    seal(&keys.local, number(9), offset, &mut packet).unwrap();
    let sealed = packet.clone();

    let header = remove_header_protection(&keys.local.header, None, offset, &mut packet).unwrap();
    assert_eq!(
        open(&keys.local.packet, header, &mut packet[..header.size() - 1]),
        Err(CryptoError)
    );
    let last = packet.len() - 1;
    packet[last] ^= 1;
    assert_eq!(
        open(&keys.local.packet, header, &mut packet),
        Err(CryptoError)
    );

    // Under the other direction's keys, the packet number is wrong as well as the tag.
    let mut packet = sealed;
    let header = remove_header_protection(&keys.remote.header, None, offset, &mut packet).unwrap();
    assert!(open(&keys.remote.packet, header, &mut packet).is_err());
}

/// A packet number that would be recovered beyond the largest is refused.
#[test]
fn a_packet_number_beyond_the_largest_is_refused() {
    let keys = initial_keys(Version::V1);
    let (mut packet, offset) = initial_packet(Version::V1, &[7; 4], &[], 1, &[0; 8]);
    seal(&keys.local, number(5), offset, &mut packet).unwrap();
    assert_eq!(
        receive(&keys.local, Some(PacketNumber::MAX), &mut packet),
        Err(CryptoError)
    );
}

#[test]
fn versions_map_to_the_providers() {
    assert_eq!(tls_version(Version::V1), Some(crate::tls::Version::V1));
    assert_eq!(tls_version(Version::V2), Some(crate::tls::Version::V2));
    assert_eq!(tls_version(Version(0xff00_001d)), None);
    assert_eq!(tls_version(Version(0)), None);
}

/// A header key whose mask is fixed, with every bit a provider may set.
struct FixedMask;

impl HeaderKey for FixedMask {
    fn mask(&self, _: &[u8; crate::tls::SAMPLE_SIZE]) -> [u8; 5] {
        [0x1f, 0xa1, 0xb2, 0xc3, 0xd4]
    }
}

/// Removing header protection changes exactly the bits RFC 9001 §5.4.1 names, and no others: the four low bits of a long header's first octet, the five low bits of a short one's, and as many packet number bytes as the unprotected first octet states.
#[test]
fn header_protection_masks_exactly_the_bits_it_should() {
    const OFFSET: usize = 5;
    for (form, bits) in [(0xc0, 0x0f), (0x40, 0x1f)] {
        for size in 1..=4 {
            let mut packet: Vec<u8> = (0..OFFSET + PROTECTED_SIZE_LOWER_LIMIT)
                .map(|index| index as u8 ^ 0x5a)
                .collect();
            // Protected, the size bits are the unprotected ones masked by the mask's two lowest bits.
            packet[0] = form | ((size as u8 - 1) ^ 0x03);
            let mut expected = packet.clone();
            expected[0] ^= 0x1f & bits;
            for (byte, mask) in expected[OFFSET..OFFSET + size]
                .iter_mut()
                .zip([0xa1, 0xb2, 0xc3, 0xd4])
            {
                *byte ^= mask;
            }
            let header = remove_header_protection(&FixedMask, None, OFFSET, &mut packet).unwrap();
            assert_eq!(packet, expected, "{form:#x} {size}");
            assert_eq!(
                (header.first_octet(), header.size()),
                (expected[0], OFFSET + size)
            );
        }
    }
}
