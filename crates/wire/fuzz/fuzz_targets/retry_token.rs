// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A server issues a Retry for fields the fuzzer chooses, then the fuzzer alters the token or the Retry, or presents the token from another address, for another version or identifier, or at another time. The token is accepted exactly when nothing changed and it is within its lifetime, giving back the original identifier, and is otherwise refused as unrecognised exactly when its format byte's high bits changed. The Retry verifies exactly when unaltered. Arbitrary tokens are refused without a panic.

#![no_main]

#[path = "common/provider.rs"]
mod provider;
#[path = "common/session.rs"]
#[expect(
    dead_code,
    reason = "the toy session's key helpers serve the crypto targets"
)]
mod session;

use base_quic::retry::{RetryTokens, TokenError, verify};
use base_quic::wire::{
    ConnectionId, Header, LongHeaderFields, LongPacket, LongPacketType, RandomSource, Version,
};
use libfuzzer_sys::fuzz_target;
use provider::Provider;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const LIFETIME: Duration = Duration::from_secs(10);
const TIME: Duration = Duration::from_secs(1_800_000_000);

/// Random bytes from the fuzzer's input, then zeros.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let (&byte, rest) = self.0.split_first().unwrap_or((&0, &[]));
        self.0 = rest;
        byte
    }

    fn bytes(&mut self, size: usize) -> Vec<u8> {
        (0..size).map(|_| self.byte()).collect()
    }
}

impl RandomSource for Input<'_> {
    fn fill(&mut self, output: &mut [u8]) {
        output.iter_mut().for_each(|byte| *byte = self.byte());
    }
}

/// A client's Initial packet of `version`, to `destination`, with `token`.
fn initial(version: Version, destination: &[u8], token: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 128 + token.len()];
    let layout = LongHeaderFields {
        version,
        packet_type: LongPacketType::Initial,
        destination,
        source: &[0xc1; 8],
        token,
        packet_number_size: 4,
        fixed_bit: true,
    }
    .encode(&mut bytes)
    .unwrap();
    layout.set_length(&mut bytes, 20).unwrap();
    bytes.truncate(layout.packet_number_offset() + 20);
    bytes
}

fn long_packet(bytes: &[u8]) -> Option<LongPacket<'_>> {
    match Header::parse(bytes, |_| None) {
        Ok(Header::Long(header)) => LongPacket::parse(header).ok(),
        _ => None,
    }
}

/// One of three addresses, which differ in port or family.
fn address(index: u8) -> SocketAddr {
    match index % 3 {
        0 => SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433)),
        1 => SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4434)),
        _ => SocketAddr::from((Ipv6Addr::LOCALHOST, 4433)),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let mut tokens = RetryTokens::new(Provider, &mut input, LIFETIME).unwrap();
    let version = if input.byte() & 1 == 0 {
        Version::V1
    } else {
        Version::V2
    };
    let size = usize::from(input.byte()) % 21;
    let original = input.bytes(size);
    let size = usize::from(input.byte()) % 21;
    let source = input.bytes(size);
    let issued_at = input.byte() % 3;
    let first = initial(version, &original, b"");
    let mut output = [0; 256];
    let header = long_packet(&first).unwrap();
    let retry = tokens.retry(
        &mut input,
        header.header(),
        &source,
        address(issued_at),
        TIME,
        &mut output,
    );
    let Ok(retry) = retry else {
        assert_eq!(source, original, "only a repeated identifier is refused");
        return;
    };
    let mut retry = retry.to_vec();
    let packet = long_packet(&retry).unwrap();
    assert!(verify(&Provider, &original, &packet).unwrap());
    let issued = packet.token().to_vec();
    let mut token = issued.clone();

    // Alterations of the token, then of what it is presented with.
    let alterations = usize::from(input.byte() % 4);
    for _ in 0..alterations {
        let at = usize::from(input.byte()) % token.len();
        token[at] ^= input.byte();
    }
    match input.byte() % 4 {
        1 => token.truncate(usize::from(input.byte()) % (token.len() + 1)),
        2 => token.push(input.byte()),
        _ => {}
    }
    let choice = input.byte();
    let (presented_version, destination, from) = match choice % 4 {
        0 => (version, source.clone(), address(issued_at)),
        1 => (
            if version == Version::V1 {
                Version::V2
            } else {
                Version::V1
            },
            source.clone(),
            address(issued_at),
        ),
        2 => {
            let mut other = source.clone();
            match other.first_mut() {
                Some(byte) => *byte ^= 0x80,
                None => other.push(0),
            }
            (version, other, address(issued_at))
        }
        _ => (
            version,
            source.clone(),
            address(issued_at + 1 + input.byte() % 2),
        ),
    };
    let elapsed =
        Duration::from_millis(u64::from(u16::from_le_bytes([input.byte(), input.byte()])) * 4);
    let next = initial(presented_version, &destination, &token);
    let next = long_packet(&next).unwrap();
    let result = tokens.validate(&token, next.header(), from, TIME + elapsed);
    let unchanged = token == issued && choice % 4 == 0;
    if unchanged && elapsed < LIFETIME {
        assert_eq!(result, Ok(ConnectionId::new(&original).unwrap()));
    } else if token
        .first()
        .is_none_or(|&format| format & !1 != issued[0] & !1)
    {
        assert_eq!(result, Err(TokenError::Unrecognised));
    } else {
        assert_eq!(result, Err(TokenError::Invalid));
    }

    // Alterations of the Retry: it verifies exactly when it is unchanged.
    let pristine = retry.clone();
    for _ in 0..input.byte() % 3 {
        let at = usize::from(input.byte()) % retry.len();
        retry[at] ^= input.byte();
    }
    if let Some(packet) = long_packet(&retry) {
        assert_eq!(
            verify(&Provider, &original, &packet).unwrap(),
            retry == pristine
        );
    }

    // Whatever remains is a token presented as it is.
    let rest = input.0;
    let next = initial(version, &source, rest);
    let next = long_packet(&next).unwrap();
    let result = tokens.validate(rest, next.header(), address(issued_at), TIME);
    assert_eq!(result.is_ok(), rest == issued);
});
