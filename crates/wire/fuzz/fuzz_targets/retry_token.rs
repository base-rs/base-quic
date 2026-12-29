// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A server whose token keys change after a confidentiality limit the fuzzer chooses issues Retries for fields the fuzzer chooses, then the fuzzer alters one of the tokens or the Retry, or presents the token from another address, for another version or identifier, or at another time, before or after it was issued. The token is accepted exactly when nothing changed, its key is the current one or the one before, and it is within its lifetime, giving back the original identifier, and is otherwise refused as unrecognised exactly when its format byte's high bits changed or its size is not one a token has. The Retry verifies exactly when unaltered. Arbitrary tokens are refused without a panic; since the keys come from a hash of the whole input, they include those bytes, and the fuzzer cannot make them an issued token.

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
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

const LIFETIME: Duration = Duration::from_secs(10);
const TIME: Duration = Duration::from_secs(1_800_000_000);

/// Bytes from the fuzzer's input, then zeros.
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

/// Secrets that never repeat, as from an unpredictable source: a hash of the whole input and a count. Keys of each input are its own, so that the fuzzer cannot carry a token from one input to another, where the oracle would count it as forged.
struct Secrets(u64, u64);

impl RandomSource for Secrets {
    fn fill(&mut self, output: &mut [u8]) {
        self.1 += 1;
        for (chunk, index) in output.chunks_mut(8).zip(0_u64..) {
            let mut hasher = DefaultHasher::new();
            (self.0, self.1, index).hash(&mut hasher);
            chunk.copy_from_slice(&hasher.finish().to_le_bytes()[..chunk.len()]);
        }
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

/// One of four addresses, which differ in port or family, but for the last, the first's IPv4 address mapped into IPv6.
fn address(index: u8) -> SocketAddr {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
    match index % 4 {
        0 => SocketAddr::from((ipv4, 4433)),
        1 => SocketAddr::from((ipv4, 4434)),
        2 => SocketAddr::from((Ipv6Addr::LOCALHOST, 4433)),
        _ => SocketAddr::from((ipv4.to_ipv6_mapped(), 4433)),
    }
}

/// Which client an address of [`address`] is: a mapped address is its IPv4 address's.
fn client(index: u8) -> u8 {
    match index % 4 {
        3 => 0,
        index => index,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let count_limit = u64::from(input.byte() % 4) + 1;
    session::CONFIDENTIALITY_LIMIT.store(count_limit, Ordering::Relaxed);
    let mut hasher = DefaultHasher::new();
    data.hash(&mut hasher);
    let mut secrets = Secrets(hasher.finish(), 0);
    let mut tokens = RetryTokens::new(Provider, &mut secrets, LIFETIME).unwrap();
    let version = if input.byte() & 1 == 0 {
        Version::V1
    } else {
        Version::V2
    };
    let size = usize::from(input.byte()) % 21;
    let original = input.bytes(size);
    let size = usize::from(input.byte()) % 21;
    let source = input.bytes(size);
    let issued_at = input.byte() % 4;
    let first = initial(version, &original, b"");
    let header = long_packet(&first).unwrap();

    // Several Retries, each with its own token, under the keys that change after `count_limit`.
    let count = u64::from(input.byte() % 8) + 1;
    let mut retries = Vec::new();
    for _ in 0..count {
        let mut output = [0; 256];
        let retry = tokens.retry(
            &mut secrets,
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
        retries.push(retry.to_vec());
    }
    // The token at `index` is sealed under the key `index / count_limit`, and the server holds the last two.
    let current = (count - 1) / count_limit;
    let held = |index: usize| current - index as u64 / count_limit <= 1;
    let issued: Vec<Vec<u8>> = retries
        .iter()
        .map(|retry| {
            let packet = long_packet(retry).unwrap();
            assert!(verify(&Provider, version, &original, &packet).unwrap());
            packet.token().to_vec()
        })
        .collect();
    let pick = usize::from(input.byte()) % issued.len();
    let mut token = issued[pick].clone();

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
    let mut presented_version = version;
    let mut destination = source.clone();
    let mut from = issued_at;
    match choice % 4 {
        1 => {
            presented_version = if version == Version::V1 {
                Version::V2
            } else {
                Version::V1
            }
        }
        2 => match destination.first_mut() {
            Some(byte) => *byte ^= 0x80,
            None => destination.push(0),
        },
        3 => from = input.byte() % 4,
        _ => {}
    }
    // Up to twice the lifetime before or after the Retry was issued; within the lifetime either side, it is accepted.
    let offset = i64::from(i16::from_le_bytes([input.byte(), input.byte()]));
    let elapsed = offset * 2 * LIFETIME.as_millis() as i64 / 32768;
    let time = shifted(TIME, elapsed);
    let next = initial(presented_version, &destination, &token);
    let next = long_packet(&next).unwrap();
    let result = tokens.validate(&token, next.header(), address(from), time);
    let unchanged = token == issued[pick]
        && presented_version == version
        && destination == source
        && client(from) == client(issued_at);
    let within = elapsed.unsigned_abs() < LIFETIME.as_millis() as u64;
    if unchanged && held(pick) && within {
        assert_eq!(result, Ok(ConnectionId::new(&original).unwrap()));
    } else if token
        .first()
        .is_none_or(|&format| format & !1 != issued[pick][0] & !1)
        || !(33..=53).contains(&token.len())
    {
        assert_eq!(result, Err(TokenError::Unrecognised));
    } else {
        assert_eq!(result, Err(TokenError::Invalid));
    }

    // Alterations of a Retry: it verifies exactly when it is unchanged.
    let mut retry = retries[pick].clone();
    for _ in 0..input.byte() % 3 {
        let at = usize::from(input.byte()) % retry.len();
        retry[at] ^= input.byte();
    }
    if let Some(packet) = long_packet(&retry) {
        assert_eq!(
            verify(&Provider, version, &original, &packet).unwrap(),
            retry == retries[pick]
        );
    }

    // Whatever remains is a token presented as it is, which the keys, hashed from it too, never accept.
    let rest = input.0;
    let next = initial(version, &source, rest);
    let next = long_packet(&next).unwrap();
    let result = tokens.validate(rest, next.header(), address(issued_at), TIME);
    let expected = issued
        .iter()
        .enumerate()
        .any(|(index, token)| token == rest && held(index));
    assert_eq!(result.is_ok(), expected);
});

/// `time` moved by `milliseconds`, which may be negative.
fn shifted(time: Duration, milliseconds: i64) -> Duration {
    let change = Duration::from_millis(milliseconds.unsigned_abs());
    if milliseconds < 0 {
        time - change
    } else {
        time + change
    }
}
