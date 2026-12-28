// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Builds a routing configuration from the first bytes, then checks that reading arbitrary bytes as an identifier agrees between the full and the shortened decryption, that routing them as a packet agrees with reading the identifier alone, and that an identifier made from them reads back.

#![no_main]

use base_quic_wire::{
    Codepoint, ConnectionIdCodec, ConnectionIdCodecs, Header, RoutingConfiguration, ServerId,
    ServerIdProtection,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((&[sizes, server_use_size, flags], rest)) = input.split_first_chunk::<3>() else {
        return;
    };
    let Some((key, rest)) = rest.split_first_chunk::<16>() else {
        return;
    };
    let configuration = RoutingConfiguration {
        codepoint: Codepoint::new(flags % 7).unwrap(),
        server_id_size: usize::from(sizes >> 4),
        nonce_size: usize::from(sizes & 0x0f) + 4,
        server_use_size: usize::from(server_use_size % 16),
        self_described_size: flags & 0x80 != 0,
        protection: if flags & 0x40 != 0 {
            ServerIdProtection::Encrypted(*key)
        } else {
            ServerIdProtection::ClearText
        },
    };
    let Ok(codec) = ConnectionIdCodec::new(configuration) else {
        return;
    };
    // Arbitrary bytes read alike whichever way, or not at all when too short.
    let plaintext = codec.decode(rest);
    assert_eq!(plaintext.is_some(), rest.len() > codec.plaintext_size());
    assert_eq!(
        plaintext.map(|plaintext| plaintext.server_id()),
        codec.server_id(rest)
    );

    // Routing a packet, which reads whole blocks past the identifier, agrees with reading the identifier alone.
    let mut codecs = ConnectionIdCodecs::new();
    codecs.insert(codec.clone());
    if let Ok(header) = Header::parse(rest, |after| codecs.connection_id_size(after)) {
        let destination = header.destination();
        let expected = codecs
            .server_id(destination)
            .filter(|_| destination.len() > codec.plaintext_size());
        assert_eq!(codecs.route(&header), expected);
    }

    let plaintext_size = codec.plaintext_size();
    let Some(fields) = rest.get(..plaintext_size + configuration.server_use_size + 1) else {
        return;
    };
    let server_id = ServerId::new(&fields[..configuration.server_id_size]).unwrap();
    let nonce = &fields[configuration.server_id_size..plaintext_size];
    let server_use = &fields[plaintext_size..fields.len() - 1];
    let identifier = codec
        .encode(&server_id, nonce, fields[fields.len() - 1], server_use)
        .unwrap();
    assert_eq!(identifier.len(), codec.connection_id_size());
    assert_eq!(Codepoint::of(identifier[0]), Some(configuration.codepoint));
    assert_eq!(&identifier[1 + plaintext_size..], server_use);
    assert_eq!(codec.server_id(&identifier), Some(server_id));
    let plaintext = codec.decode(&identifier).unwrap();
    assert_eq!(
        (plaintext.server_id(), plaintext.nonce()),
        (server_id, nonce)
    );
});
