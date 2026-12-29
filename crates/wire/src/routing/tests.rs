// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    Codepoint, ConnectionIdCodec, ConnectionIdCodecs, PLAINTEXT_SIZE_LIMIT, RoutingConfiguration,
    RoutingConfigurationError, ServerIdProtection, is_unroutable,
};
use crate::{Header, ServerId};
use aes::{
    Aes128,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use std::{format, vec::Vec};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn key(text: &str) -> [u8; 16] {
    hex(text).try_into().unwrap()
}

fn configuration(
    codepoint: u8,
    server_id_size: usize,
    nonce_size: usize,
    protection: ServerIdProtection,
) -> RoutingConfiguration {
    RoutingConfiguration {
        codepoint: Codepoint::new(codepoint).unwrap(),
        server_id_size,
        nonce_size,
        server_use_size: 0,
        self_described_size: true,
        protection,
    }
}

/// Checks one vector of QUIC-LB, whose first octets describe the size. The codepoint bits of the last vector of Appendix B.2 disagree with its stated configuration, so for it, with `whole_first_octet` false, only the size bits are compared.
fn check_vector_with(
    whole_first_octet: bool,
    codepoint: u8,
    protection: ServerIdProtection,
    server_id: &str,
    nonce: &str,
    expected: &str,
) {
    let server_id = hex(server_id);
    let nonce = hex(nonce);
    let expected = hex(expected);
    let codec = ConnectionIdCodec::new(configuration(
        codepoint,
        server_id.len(),
        nonce.len(),
        protection,
    ))
    .unwrap();
    let server_id = ServerId::new(&server_id).unwrap();
    let identifier = codec.encode(&server_id, &nonce, 0, &[]).unwrap();
    assert_eq!(identifier.len(), expected.len());
    if whole_first_octet {
        assert_eq!(identifier[0], expected[0]);
    } else {
        assert_eq!(identifier[0] & 0x1f, expected[0] & 0x1f);
    }
    assert_eq!(identifier[1..], expected[1..]);
    assert_eq!(codec.server_id(&expected), Some(server_id));
    let plaintext = codec.decode(&expected).unwrap();
    assert_eq!(plaintext.server_id(), server_id);
    assert_eq!(plaintext.nonce(), nonce);
}

fn check_vector(
    codepoint: u8,
    protection: ServerIdProtection,
    server_id: &str,
    nonce: &str,
    expected: &str,
) {
    check_vector_with(true, codepoint, protection, server_id, nonce, expected);
}

/// Encoding identifiers in a batch writes what encoding each alone does, with zeros for the server's bytes: in clear text, with one AES block, with three or four passes, odd and even plaintexts, and a self-described size.
#[test]
fn a_batch_encodes_as_one_at_a_time() {
    let encrypted = ServerIdProtection::Encrypted(key("fdf726a9893ec05c0632d3956680baf0"));
    let cases = [
        (1, 4, 0, false, ServerIdProtection::ClearText),
        (4, 12, 0, false, encrypted),
        (3, 8, 2, false, encrypted),
        (3, 5, 0, true, encrypted),
        (8, 5, 0, false, encrypted),
        (4, 14, 1, false, encrypted),
        (1, 18, 0, false, encrypted),
    ];
    for (server_id_size, nonce_size, server_use_size, self_described_size, protection) in cases {
        let codec = ConnectionIdCodec::new(RoutingConfiguration {
            codepoint: Codepoint::new(2).unwrap(),
            server_id_size,
            nonce_size,
            server_use_size,
            self_described_size,
            protection,
        })
        .unwrap();
        let server_id = ServerId::new(&[0x5a, 1, 2, 3, 4, 5, 6, 7][..server_id_size]).unwrap();
        let nonces: [[u8; PLAINTEXT_SIZE_LIMIT]; 3] =
            core::array::from_fn(|index| core::array::from_fn(|at| (31 * index + 7 * at) as u8));
        let random_bits = [0x0b, 0x15, 0xff];
        let batch = codec.encode_batch(&server_id, &nonces, &random_bits);
        for index in 0..3 {
            let alone = codec
                .encode(
                    &server_id,
                    &nonces[index][..nonce_size],
                    random_bits[index],
                    &[0; 2][..server_use_size],
                )
                .unwrap();
            assert_eq!(
                &batch[index][..alone.len()],
                &*alone,
                "{server_id_size} + {nonce_size}"
            );
            assert!(batch[index][alone.len()..].iter().all(|&byte| byte == 0));
        }
    }
}

#[test]
fn matches_the_four_pass_example() {
    // QUIC-LB §5.4.2.4, whose tenth step misprints the operand it XORs as `b3e4357c` for the AES output `b334357c` printed above it, while its result is right. The decryption pseudocode of §5.5.2 also clears `left_1` where it means `right_1`.
    check_vector(
        0,
        ServerIdProtection::Encrypted(key("fdf726a9893ec05c0632d3956680baf0")),
        "31441a",
        "9c69c275",
        "0767947d29be054a",
    );
}

#[test]
fn matches_the_encrypted_vectors() {
    // QUIC-LB Appendix B.2: an odd four-pass plaintext, one whose server identifier is longer than its nonce, the single-pass case, and an even four-pass plaintext.
    let protection = ServerIdProtection::Encrypted(key("8f95f09245765f80256934e50c66207f"));
    check_vector(0, protection, "ed793a", "ee080dbf", "0720b1d07b359d3c");
    check_vector(
        1,
        protection,
        "ed793a51d49b8f5fab65",
        "ee080dbf48",
        "2fcc381bc74cb4fbad2823a3d1f8fed2",
    );
    check_vector(
        2,
        protection,
        "ed793a51d49b8f5f",
        "ee080dbf48c0d1e5",
        "504dd2d05a7b0de9b2b9907afb5ecf8cc3",
    );
    check_vector_with(
        false,
        3,
        protection,
        "ed793a51d49b8f5fab",
        "ee080dbf48c0d1e55d",
        "125779c9cc86beb3a3a4a3ca96fce4bfe0cdbc",
    );
}

#[test]
fn matches_the_clear_text_vector() {
    // QUIC-LB Appendix B.1; its second vector's nonce has an odd number of digits, so it is not used.
    check_vector(
        0,
        ServerIdProtection::ClearText,
        "c4605e",
        "4504cc4f",
        "07c4605e4504cc4f",
    );
}

/// A small deterministic generator, so that every size is exercised with varied bytes.
struct Bytes(u64);

impl Bytes {
    fn fill(&mut self, output: &mut [u8]) {
        for byte in output {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = self.0 as u8;
        }
    }
}

#[test]
fn every_size_round_trips() {
    let mut bytes = Bytes(0x9e37_79b9_7f4a_7c15);
    for protection in [
        ServerIdProtection::Encrypted(key("000102030405060708090a0b0c0d0e0f")),
        ServerIdProtection::ClearText,
    ] {
        for plaintext_size in 5..=19 {
            for server_id_size in 1..=plaintext_size - 4 {
                for server_use_size in [0, 19 - plaintext_size] {
                    let configuration = RoutingConfiguration {
                        server_use_size,
                        self_described_size: false,
                        ..configuration(
                            6,
                            server_id_size,
                            plaintext_size - server_id_size,
                            protection,
                        )
                    };
                    let codec = ConnectionIdCodec::new(configuration).unwrap();
                    assert_eq!(codec.configuration(), &configuration);
                    assert_eq!(codec.plaintext_size(), plaintext_size);
                    for _ in 0..8 {
                        let mut input = [0u8; 64];
                        bytes.fill(&mut input);
                        let server_id = ServerId::new(&input[..server_id_size]).unwrap();
                        let nonce = &input[16..16 + plaintext_size - server_id_size];
                        let server_use = &input[40..40 + server_use_size];
                        let identifier = codec
                            .encode(&server_id, nonce, input[63], server_use)
                            .unwrap();
                        assert_eq!(identifier.len(), codec.connection_id_size());
                        assert_eq!(identifier[0], 6 << 5 | input[63] & 0x1f);
                        assert_eq!(&identifier[1 + plaintext_size..], server_use);
                        if protection == ServerIdProtection::ClearText {
                            assert_eq!(identifier[1..1 + server_id_size], *server_id.as_bytes());
                        }
                        assert_eq!(codec.server_id(&identifier), Some(server_id));
                        let plaintext = codec.decode(&identifier).unwrap();
                        assert_eq!(plaintext.server_id(), server_id);
                        assert_eq!(plaintext.nonce(), nonce);
                        // Identifiers too short for the configuration are not read.
                        assert_eq!(codec.server_id(&identifier[..plaintext_size]), None);
                        assert_eq!(codec.decode(&identifier[..plaintext_size]), None);
                    }
                }
            }
        }
    }
}

#[test]
fn encryption_changes_every_nonce_bit_of_the_identifier() {
    // Flipping one nonce bit flips about half the ciphertext's bits, not just the bit itself, and changes the bytes where the server identifier's plaintext sits.
    let codec = ConnectionIdCodec::new(configuration(
        0,
        3,
        4,
        ServerIdProtection::Encrypted([7; 16]),
    ))
    .unwrap();
    let server_id = ServerId::new(&[1, 2, 3]).unwrap();
    let base = codec.encode(&server_id, &[0; 4], 0, &[]).unwrap();
    for bit in 0..32 {
        let mut nonce = [0u8; 4];
        nonce[bit / 8] = 1 << (bit % 8);
        let other = codec.encode(&server_id, &nonce, 0, &[]).unwrap();
        let changed: u32 = base[1..]
            .iter()
            .zip(&other[1..])
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        assert!(changed >= 8, "bit {bit} changed only {changed} bits");
        assert_ne!(base[1..4], other[1..4], "bit {bit}");
        assert_eq!(codec.server_id(&other), Some(server_id));
    }
}

#[test]
fn encode_refuses_sizes_other_than_the_configurations() {
    let codec = ConnectionIdCodec::new(RoutingConfiguration {
        server_use_size: 2,
        ..configuration(1, 2, 4, ServerIdProtection::ClearText)
    })
    .unwrap();
    let server_id = ServerId::new(&[1, 2]).unwrap();
    assert!(codec.encode(&server_id, &[0; 4], 0, &[0; 2]).is_some());
    assert_eq!(
        codec.encode(&ServerId::new(&[1]).unwrap(), &[0; 4], 0, &[0; 2]),
        None
    );
    assert_eq!(codec.encode(&server_id, &[0; 5], 0, &[0; 2]), None);
    assert_eq!(codec.encode(&server_id, &[0; 4], 0, &[0; 1]), None);
}

#[test]
fn refuses_sizes_outside_the_limits() {
    let check = |server_id_size, nonce_size, server_use_size| {
        ConnectionIdCodec::new(RoutingConfiguration {
            server_use_size,
            ..configuration(0, server_id_size, nonce_size, ServerIdProtection::ClearText)
        })
        .map(|_| ())
    };
    assert_eq!(check(0, 4, 0), Err(RoutingConfigurationError::ServerIdSize));
    assert_eq!(
        check(16, 4, 0),
        Err(RoutingConfigurationError::ServerIdSize)
    );
    assert_eq!(check(1, 3, 0), Err(RoutingConfigurationError::NonceSize));
    assert_eq!(
        check(15, 5, 0),
        Err(RoutingConfigurationError::PlaintextSize)
    );
    assert_eq!(
        check(15, 4, 1),
        Err(RoutingConfigurationError::ConnectionIdSize)
    );
    assert_eq!(check(15, 4, 0), Ok(()));
    assert_eq!(check(1, 4, 14), Ok(()));
    for (error, text) in [
        (
            RoutingConfigurationError::ServerIdSize,
            "server identifier size is not 1 to 15 bytes",
        ),
        (
            RoutingConfigurationError::NonceSize,
            "nonce size is less than 4 bytes",
        ),
        (
            RoutingConfigurationError::PlaintextSize,
            "server identifier and nonce exceed 19 bytes",
        ),
        (
            RoutingConfigurationError::ConnectionIdSize,
            "connection identifier exceeds 20 bytes",
        ),
    ] {
        assert_eq!(format!("{error}"), text);
    }
}

#[test]
fn codepoints_are_the_first_three_bits() {
    assert_eq!(Codepoint::new(6).map(Codepoint::value), Some(6));
    assert_eq!(Codepoint::new(7), None);
    assert_eq!(Codepoint::of(0xbf), Codepoint::new(5));
    assert_eq!(Codepoint::of(0xe0), None);
    assert!(is_unroutable(0xe0) && is_unroutable(0xff));
    assert!(!is_unroutable(0xdf));
}

#[test]
fn debug_never_shows_the_key() {
    let codec = ConnectionIdCodec::new(configuration(
        0,
        3,
        4,
        ServerIdProtection::Encrypted([0xab; 16]),
    ))
    .unwrap();
    let text = format!("{codec:?}");
    assert!(
        text.contains("protection: Encrypted") && !text.contains("171"),
        "{text}"
    );
    assert_eq!(format!("{:?}", ServerIdProtection::ClearText), "ClearText");
}

#[test]
fn codecs_are_found_by_codepoint() {
    let mut codecs = ConnectionIdCodecs::new();
    let first = ConnectionIdCodec::new(configuration(
        2,
        3,
        4,
        ServerIdProtection::Encrypted([1; 16]),
    ))
    .unwrap();
    let second = ConnectionIdCodec::new(RoutingConfiguration {
        server_use_size: 3,
        ..configuration(2, 4, 8, ServerIdProtection::ClearText)
    })
    .unwrap();
    assert!(codecs.insert(first.clone()).is_none());
    let server_id = ServerId::new(&[9, 8, 7]).unwrap();
    let identifier = first.encode(&server_id, &[1, 2, 3, 4], 0, &[]).unwrap();
    assert_eq!(codecs.server_id(&identifier), Some(server_id));
    assert_eq!(codecs.connection_id_size(&identifier), Some(8));
    assert_eq!(
        codecs
            .get(Codepoint::new(2).unwrap())
            .map(ConnectionIdCodec::plaintext_size),
        Some(7)
    );

    // A newer configuration at the same codepoint replaces the older.
    assert_eq!(
        codecs.insert(second).map(|codec| codec.plaintext_size()),
        Some(7)
    );
    assert_eq!(codecs.connection_id_size(&identifier), Some(16));
    assert_eq!(
        codecs
            .remove(Codepoint::new(2).unwrap())
            .map(|codec| codec.plaintext_size()),
        Some(12)
    );
    assert_eq!(
        codecs
            .remove(Codepoint::new(2).unwrap())
            .map(|codec| codec.plaintext_size()),
        None
    );

    // Unknown codepoints, empty identifiers and unroutable ones.
    assert_eq!(codecs.server_id(&identifier), None);
    assert_eq!(codecs.connection_id_size(&identifier), None);
    assert_eq!(codecs.connection_id_size(&[]), None);
    assert_eq!(codecs.server_id(&[]), None);
    assert_eq!(codecs.connection_id_size(&[0xe7, 0, 0]), Some(8));
    // Unroutable identifiers may describe up to 32 bytes, but versions 1 and 2 allow 20.
    assert_eq!(codecs.connection_id_size(&[0xf3]), Some(20));
    assert_eq!(codecs.connection_id_size(&[0xf4]), None);
    assert_eq!(codecs.server_id(&[0xe7; 8]), None);
    assert!(format!("{:?}", ConnectionIdCodecs::default()).starts_with("ConnectionIdCodecs"));
}

#[test]
fn routes_packets_by_their_destination() {
    let mut codecs = ConnectionIdCodecs::new();
    for (codepoint, server_id_size, nonce_size) in [(0, 3, 4), (1, 4, 12), (2, 8, 5), (3, 9, 9)] {
        codecs.insert(
            ConnectionIdCodec::new(configuration(
                codepoint,
                server_id_size,
                nonce_size,
                ServerIdProtection::Encrypted([codepoint; 16]),
            ))
            .unwrap(),
        );
    }
    codecs.insert(
        ConnectionIdCodec::new(configuration(4, 3, 5, ServerIdProtection::ClearText)).unwrap(),
    );
    for codepoint in 0..5 {
        let codec = codecs.get(Codepoint::new(codepoint).unwrap()).unwrap();
        let server_id = ServerId::new(
            &[0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f, 0x11]
                [..codec.configuration().server_id_size],
        )
        .unwrap();
        let identifier = codec
            .encode(
                &server_id,
                &[0x5a; 12][..codec.configuration().nonce_size],
                0,
                &[],
            )
            .unwrap();
        // Short headers, alone and followed by a payload, which lets whole blocks be loaded.
        for payload in [0, 1, 40] {
            let mut packet = std::vec![0x40];
            packet.extend_from_slice(&identifier);
            packet.resize(packet.len() + payload, 0xee);
            let header = Header::parse(&packet, |rest| codecs.connection_id_size(rest)).unwrap();
            assert_eq!(codecs.route(&header), Some(server_id));
        }
        // Long headers, with the source identifier after the destination.
        let mut packet = std::vec![0xc0, 0, 0, 0, 1, identifier.len() as u8];
        packet.extend_from_slice(&identifier);
        packet.extend_from_slice(&[8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let header = Header::parse(&packet, |_| None).unwrap();
        assert_eq!(codecs.route(&header), Some(server_id));
        // A long header whose destination is too short for its configuration is not read past its end.
        let mut packet = std::vec![0xc0, 0, 0, 0, 1, codec.plaintext_size() as u8];
        packet.extend_from_slice(&identifier[..codec.plaintext_size()]);
        packet.extend_from_slice(&[20]);
        packet.extend_from_slice(&identifier);
        packet.extend_from_slice(&[0; 20 - 1]);
        packet.truncate(7 + codec.plaintext_size() + 20);
        let header = Header::parse(&packet, |_| None).unwrap();
        assert_eq!(codecs.route(&header), None);
    }
    // Empty destinations and codepoints not in use are not routed.
    let empty = [0xc0, 0, 0, 0, 1, 0, 0];
    assert_eq!(
        codecs.route(&Header::parse(&empty, |_| None).unwrap()),
        None
    );
    let unknown = [0xc0, 0, 0, 0, 1, 8, 0xa0, 1, 2, 3, 4, 5, 6, 7, 0];
    assert_eq!(
        codecs.route(&Header::parse(&unknown, |_| None).unwrap()),
        None
    );
}

/// QUIC-LB §5.4 as the draft writes it, byte by byte, with no code shared with the codec: AES-128-ECB of the whole block at 16 bytes, and otherwise four passes over halves, clearing the shared nibble of odd sizes after each.
fn reference_encrypt(key: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes128::new(key.into());
    let encrypt = |block: [u8; 16]| -> [u8; 16] {
        let mut block = block.into();
        aes.encrypt_block(&mut block);
        block.into()
    };
    let size = plaintext.len();
    if size == 16 {
        return encrypt(plaintext.try_into().unwrap()).to_vec();
    }
    let half = size.div_ceil(2);
    let odd = size % 2 == 1;
    let mut left = plaintext[..half].to_vec();
    let mut right = plaintext[size - half..].to_vec();
    let clear = |left: &mut Vec<u8>, right: &mut Vec<u8>| {
        if odd {
            left[half - 1] &= 0xf0;
            right[0] &= 0x0f;
        }
    };
    clear(&mut left, &mut right);
    let expand = |pass: u8, input: &[u8]| {
        let mut block = [0u8; 16];
        block[..input.len()].copy_from_slice(input);
        block[14] = size as u8;
        block[15] = pass;
        block
    };
    for pass in 1..=4u8 {
        if pass % 2 == 1 {
            let result = encrypt(expand(pass, &left));
            right
                .iter_mut()
                .zip(&result)
                .for_each(|(byte, mask)| *byte ^= mask);
        } else {
            let result = encrypt(expand(pass, &right));
            left.iter_mut()
                .zip(&result)
                .for_each(|(byte, mask)| *byte ^= mask);
        }
        clear(&mut left, &mut right);
    }
    if odd {
        left[half - 1] |= right[0];
        left.extend_from_slice(&right[1..]);
    } else {
        left.extend_from_slice(&right);
    }
    left
}

/// Every plaintext size and every division of it between server identifier and nonce, against the reference rather than the codec's own inverse.
#[test]
fn matches_a_byte_wise_reference_at_every_size() {
    let mut bytes = Bytes(0x0123_4567_89ab_cdef);
    for size in 5..=19 {
        for server_id_size in 1..=size - 4 {
            for _ in 0..4 {
                let mut key = [0u8; 16];
                bytes.fill(&mut key);
                let mut plaintext = [0u8; 19];
                bytes.fill(&mut plaintext[..size]);
                let plaintext = &plaintext[..size];
                let codec = ConnectionIdCodec::new(configuration(
                    1,
                    server_id_size,
                    size - server_id_size,
                    ServerIdProtection::Encrypted(key),
                ))
                .unwrap();
                let server_id = ServerId::new(&plaintext[..server_id_size]).unwrap();
                let identifier = codec
                    .encode(&server_id, &plaintext[server_id_size..], 0, &[])
                    .unwrap();
                assert_eq!(
                    identifier[1..],
                    reference_encrypt(&key, plaintext),
                    "size {size}, server identifier {server_id_size}"
                );
                assert_eq!(codec.server_id(&identifier), Some(server_id));
            }
        }
    }
}

/// A router may divide the plaintext differently from its servers, as long as the sizes sum alike (QUIC-LB §5.3): it then reads a prefix of their server identifiers, here to choose a host whose servers share it.
#[test]
fn a_router_reads_a_prefix_of_a_longer_server_identifier() {
    for protection in [
        ServerIdProtection::Encrypted([0x24; 16]),
        ServerIdProtection::ClearText,
    ] {
        let server = ConnectionIdCodec::new(configuration(2, 3, 4, protection)).unwrap();
        let router = ConnectionIdCodec::new(configuration(2, 2, 5, protection)).unwrap();
        let server_id = ServerId::new(&[0xa1, 0xb2, 0xc3]).unwrap();
        let identifier = server.encode(&server_id, &[9, 8, 7, 6], 0, &[]).unwrap();
        assert_eq!(
            router.server_id(&identifier),
            Some(ServerId::new(&[0xa1, 0xb2]).unwrap())
        );
    }
}
