// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    PSEUDO_PACKET_PREFIX_SIZE, RETRY_SIZE_LIMIT, RetryTokens, TOKEN_OVERHEAD, TokenError, assemble,
    verify,
};
use crate::support::providers;
use crate::tls::{QuicAccept, QuicConnect, QuicConnection, SessionKeys, Version as TlsVersion};
use crate::wire::{
    ConnectionId, Header, LongHeader, LongHeaderFields, LongPacket, LongPacketType, RandomSource,
    RetryFields, Version,
};
use base_endpoint::tls::{Acceptor, Connector};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

mod round_trip;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The client's original destination identifier in RFC 9001 Appendix A.
const ORIGINAL: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// RFC 9001 and RFC 9369's Appendix A.4 Retry packets, answering an Initial packet to [`ORIGINAL`].
const VECTORS: [(Version, &str); 2] = [
    (
        Version::V1,
        "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
    ),
    (
        Version::V2,
        "cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6",
    ),
];

const CLIENT: [u8; 8] = [0xc1; 8];
const SOURCE: [u8; 8] = [0x5e; 8];
const LIFETIME: Duration = Duration::from_secs(10);
const TIME: Duration = Duration::from_secs(1_800_000_000);

fn address() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433))
}

/// A deterministic random source, xorshift64.
struct Sequence(u64);

impl RandomSource for Sequence {
    fn fill(&mut self, output: &mut [u8]) {
        for byte in output {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = self.0 as u8;
        }
    }
}

fn long_header(bytes: &[u8]) -> LongHeader<'_> {
    let Ok(Header::Long(header)) = Header::parse(bytes, |_| None) else {
        panic!("a long header");
    };
    header
}

fn long_packet(bytes: &[u8]) -> LongPacket<'_> {
    LongPacket::parse(long_header(bytes)).unwrap()
}

/// A client's Initial packet of `version`, to `destination` from [`CLIENT`], with `token` and 20 bytes of packet number and payload.
fn initial(version: Version, destination: &[u8], token: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 128 + token.len()];
    let layout = LongHeaderFields {
        version,
        packet_type: LongPacketType::Initial,
        destination,
        source: &CLIENT,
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

/// A long header's version-independent fields, with identifiers of any size up to 255 bytes, as RFC 8999 allows.
fn raw(version: u32, destination: &[u8], source: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xc0];
    bytes.extend_from_slice(&version.to_be_bytes());
    for identifier in [destination, source] {
        bytes.push(identifier.len() as u8);
        bytes.extend_from_slice(identifier);
    }
    bytes.resize(bytes.len() + 24, 0);
    bytes
}

/// A provider that delegates to another, but computes no Retry tags, as providers written before them, and whose Initial keys fail once `keys_limit` have been made.
struct Limited<P> {
    provider: P,
    keys_limit: AtomicUsize,
}

impl<P> Limited<P> {
    fn new(provider: P, keys_limit: usize) -> Self {
        Self {
            provider,
            keys_limit: AtomicUsize::new(keys_limit),
        }
    }

    fn take_keys(&self) -> io::Result<()> {
        let limit = self.keys_limit.load(Ordering::Relaxed);
        if limit == 0 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.keys_limit.store(limit - 1, Ordering::Relaxed);
        Ok(())
    }
}

impl QuicConnect for Limited<Connector> {
    type Session = QuicConnection;

    fn initial_keys(
        &self,
        version: TlsVersion,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<QuicConnection>> {
        self.take_keys()?;
        self.provider.initial_keys(version, connection_id)
    }

    fn connect(
        &self,
        server_name: &str,
        version: TlsVersion,
        transport_parameters: &[u8],
    ) -> io::Result<QuicConnection> {
        self.provider
            .connect(server_name, version, transport_parameters)
    }
}

impl QuicAccept for Limited<Acceptor> {
    type Session = QuicConnection;

    fn initial_keys(
        &self,
        version: TlsVersion,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<QuicConnection>> {
        self.take_keys()?;
        self.provider.initial_keys(version, connection_id)
    }

    fn accept(
        &self,
        version: TlsVersion,
        transport_parameters: &[u8],
    ) -> io::Result<QuicConnection> {
        self.provider.accept(version, transport_parameters)
    }
}

#[test]
fn a_client_verifies_the_rfc_vectors_and_nothing_altered() {
    let (connector, _) = providers();
    for (version, text) in VECTORS {
        let mut bytes = hex(text);
        let packet = long_packet(&bytes);
        assert_eq!(packet.version(), version);
        assert!(verify(&connector, version, &ORIGINAL, &packet).unwrap());
        assert!(!verify(&connector, version, &ORIGINAL[..7], &packet).unwrap());
        // A Retry of the other version, which a client of this one ignores (RFC 9369 §4.1), even with the tag of this one's key, which anyone who saw the Initial packet can compute.
        let other = if version == Version::V1 {
            Version::V2
        } else {
            Version::V1
        };
        assert!(!verify(&connector, other, &ORIGINAL, &packet).unwrap());
        let mut relabelled = bytes[..bytes.len() - 16].to_vec();
        relabelled[1..5].copy_from_slice(&other.0.to_be_bytes());
        // Version 1 numbers Retry 0b11, and version 2 0b00.
        relabelled[0] ^= 0b0011_0000;
        let pseudo_packet = [&[ORIGINAL.len() as u8][..], &ORIGINAL, &relabelled].concat();
        let tls = crate::protection::tls_version(version).unwrap();
        let tag = connector.retry_integrity_tag(tls, &pseudo_packet).unwrap();
        relabelled.extend_from_slice(&tag);
        let relabelled = long_packet(&relabelled);
        assert_eq!(relabelled.version(), other);
        assert!(!verify(&connector, version, &ORIGINAL, &relabelled).unwrap());
        // Every changed bit that still parses as a long packet fails, the unused bits included.
        for at in 0..bytes.len() {
            for bit in 0..8 {
                bytes[at] ^= 1 << bit;
                if let Ok(Header::Long(header)) = Header::parse(&bytes, |_| None)
                    && let Ok(packet) = LongPacket::parse(header)
                {
                    assert!(
                        !verify(&connector, version, &ORIGINAL, &packet).unwrap(),
                        "byte {at}, bit {bit}"
                    );
                }
                bytes[at] ^= 1 << bit;
            }
        }
    }
}

#[test]
fn a_server_writes_the_rfc_vectors() {
    let (_, acceptor) = providers();
    let source = hex("f067a5502a4262b5");
    for (version, text) in VECTORS {
        let fields = RetryFields {
            version,
            destination: b"",
            source: &source,
            unused_bits: 0x0f,
        };
        let mut output = [0; 128];
        let retry = assemble(&acceptor, &fields, &ORIGINAL, &mut output, |token| {
            token.get_mut(..5)?.copy_from_slice(b"token");
            Some((5, 0))
        })
        .unwrap();
        assert_eq!(retry, hex(text));
    }
}

#[test]
fn a_client_refuses_what_is_not_a_retry_for_it() {
    let (connector, acceptor) = providers();
    // An Initial packet.
    let bytes = initial(Version::V1, &ORIGINAL, b"");
    assert!(!verify(&connector, Version::V1, &ORIGINAL, &long_packet(&bytes)).unwrap());
    // A Retry whose source is the identifier the client sent to.
    let fields = RetryFields {
        version: Version::V1,
        destination: &CLIENT,
        source: &SOURCE,
        unused_bits: 0,
    };
    let mut output = vec![0; 2 * RETRY_SIZE_LIMIT];
    let retry = assemble(&acceptor, &fields, &ORIGINAL, &mut output, |token| {
        token[0] = 1;
        Some((1, 0))
    })
    .unwrap()
    .to_vec();
    let packet = long_packet(&retry);
    assert!(verify(&connector, Version::V1, &ORIGINAL, &packet).unwrap());
    assert!(!verify(&connector, Version::V1, &SOURCE, &packet).unwrap());
    // Even with a tag computed over it, as no server of this crate writes.
    let mut repeated = retry[..retry.len() - 16].to_vec();
    let pseudo_packet = [&[SOURCE.len() as u8][..], &SOURCE, &repeated].concat();
    let tag = acceptor
        .retry_integrity_tag(TlsVersion::V1, &pseudo_packet)
        .unwrap();
    repeated.extend_from_slice(&tag);
    assert!(!verify(&connector, Version::V1, &SOURCE, &long_packet(&repeated)).unwrap());
    // An original destination identifier too long for any Initial packet.
    assert!(!verify(&connector, Version::V1, &[0; 21], &packet).unwrap());
    // A Retry at the size limit verifies, and one byte over it does not.
    for (extra, verified) in [(0, true), (1, false)] {
        let token_size = RETRY_SIZE_LIMIT - 7 - CLIENT.len() - SOURCE.len() - 16 + extra;
        let retry = assemble(&acceptor, &fields, &ORIGINAL, &mut output, |token| {
            token[..token_size].fill(7);
            Some((token_size, 0))
        })
        .unwrap()
        .to_vec();
        assert_eq!(retry.len(), RETRY_SIZE_LIMIT + extra);
        assert_eq!(
            verify(&connector, Version::V1, &ORIGINAL, &long_packet(&retry)).unwrap(),
            verified
        );
    }
    // A provider without Retry tags.
    let error = verify(&Limited::new(connector, 0), Version::V1, &ORIGINAL, &packet).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}

/// The token of the Retry `tokens` write answering an Initial packet of `version` to [`ORIGINAL`] at [`TIME`], drawing any new key's secret from a fixed sequence.
fn issued(tokens: &mut RetryTokens<Acceptor>, version: Version) -> Vec<u8> {
    issued_with(tokens, &mut Sequence(9), version)
}

/// The same, drawing any new key's secret from `random`.
fn issued_with(
    tokens: &mut RetryTokens<Acceptor>,
    random: &mut Sequence,
    version: Version,
) -> Vec<u8> {
    let first = initial(version, &ORIGINAL, b"");
    let mut output = [0; 256];
    let retry = tokens
        .retry(
            random,
            &long_header(&first),
            &SOURCE,
            address(),
            TIME,
            &mut output,
        )
        .unwrap();
    long_packet(retry).token().to_vec()
}

#[test]
fn a_server_issues_a_retry_whose_token_it_accepts_back() {
    let (connector, acceptor) = providers();
    let mut tokens = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    for version in [Version::V1, Version::V2] {
        let first = initial(version, &ORIGINAL, b"");
        let mut output = [0; 256];
        let retry = tokens
            .retry(
                &mut Sequence(9),
                &long_header(&first),
                &SOURCE,
                address(),
                TIME,
                &mut output,
            )
            .unwrap()
            .to_vec();
        let packet = long_packet(&retry);
        assert_eq!(packet.version(), version);
        assert_eq!(packet.header().destination(), CLIENT);
        assert_eq!(packet.header().source(), SOURCE);
        // The unused bits are the low four of the token's last byte.
        assert_eq!(
            packet.header().first_octet() & 0x0f,
            packet.token().last().unwrap() & 0x0f
        );
        assert!(verify(&connector, version, &ORIGINAL, &packet).unwrap());
        let token = packet.token();
        assert_eq!(token.len(), TOKEN_OVERHEAD + ORIGINAL.len());
        let next = initial(version, &SOURCE, token);
        assert_eq!(
            tokens.validate(
                token,
                &long_header(&next),
                address(),
                TIME + Duration::from_secs(1)
            ),
            Ok(ConnectionId::new(&ORIGINAL).unwrap())
        );
    }
    // Each token has its own nonce.
    assert_ne!(
        issued(&mut tokens, Version::V1),
        issued(&mut tokens, Version::V1)
    );
    // An empty original destination identifier, and the longest.
    for original in [&[][..], &[0x0d; 20]] {
        let first = initial(Version::V1, original, b"");
        let mut output = [0; 256];
        let retry = tokens
            .retry(
                &mut Sequence(9),
                &long_header(&first),
                &SOURCE,
                address(),
                TIME,
                &mut output,
            )
            .unwrap()
            .to_vec();
        let token = long_packet(&retry).token();
        let next = initial(Version::V1, &SOURCE, token);
        assert_eq!(
            tokens.validate(token, &long_header(&next), address(), TIME),
            Ok(ConnectionId::new(original).unwrap())
        );
    }
}

#[test]
fn a_token_is_accepted_only_from_its_address_for_its_connection_within_its_lifetime() {
    let (_, acceptor) = providers();
    let mut tokens = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    let token = issued(&mut tokens, Version::V1);
    let next = initial(Version::V1, &SOURCE, &token);
    let next = long_header(&next);
    let accepted = Ok(ConnectionId::new(&ORIGINAL).unwrap());
    let invalid = Err(TokenError::Invalid);
    // The same address as an IPv4-mapped IPv6 address is the same client.
    let mapped = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(), 4433));
    assert_eq!(tokens.validate(&token, &next, mapped, TIME), accepted);
    for other in [
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4434)),
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 4433)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 4433)),
    ] {
        assert_eq!(
            tokens.validate(&token, &next, other, TIME),
            invalid,
            "{other}"
        );
    }
    // Another destination identifier or version.
    for other in [
        initial(Version::V1, &ORIGINAL, &token),
        initial(Version::V1, &SOURCE[..7], &token),
        initial(Version::V2, &SOURCE, &token),
    ] {
        assert_eq!(
            tokens.validate(&token, &long_header(&other), address(), TIME),
            invalid
        );
    }
    // Its lifetime either side of the millisecond it was issued, so that clocks that lag one another agree.
    assert_eq!(
        tokens.validate(
            &token,
            &next,
            address(),
            TIME + LIFETIME - Duration::from_millis(1)
        ),
        accepted
    );
    assert_eq!(
        tokens.validate(&token, &next, address(), TIME + LIFETIME),
        invalid
    );
    assert_eq!(tokens.validate(&token, &next, address(), TIME), accepted);
    assert_eq!(
        tokens.validate(
            &token,
            &next,
            address(),
            TIME - LIFETIME + Duration::from_millis(1)
        ),
        accepted
    );
    for before in [LIFETIME, Duration::from_secs(365 * 86_400)] {
        assert_eq!(
            tokens.validate(&token, &next, address(), TIME - before),
            invalid
        );
    }
    // A token issued over IPv6 is the address's alone.
    let ipv6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 4433));
    let first = initial(Version::V1, &ORIGINAL, b"");
    let mut output = [0; 256];
    let retry = tokens
        .retry(
            &mut Sequence(9),
            &long_header(&first),
            &SOURCE,
            ipv6,
            TIME,
            &mut output,
        )
        .unwrap();
    let token = long_packet(retry).token().to_vec();
    let next = initial(Version::V1, &SOURCE, &token);
    let next = long_header(&next);
    assert_eq!(tokens.validate(&token, &next, ipv6, TIME), accepted);
    let other = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 4433));
    assert_eq!(tokens.validate(&token, &next, other, TIME), invalid);
    // The server's identifier, empty or of the longest, ends the associated data.
    for source in [&[][..], &[0x5e; 20]] {
        let retry = tokens
            .retry(
                &mut Sequence(9),
                &long_header(&first),
                source,
                address(),
                TIME,
                &mut output,
            )
            .unwrap();
        let token = long_packet(retry).token().to_vec();
        let next = initial(Version::V1, source, &token);
        assert_eq!(
            tokens.validate(&token, &long_header(&next), address(), TIME),
            accepted
        );
        // One byte fewer, for the longest, or more, for the empty one.
        let other = match source.split_last() {
            Some((_, shorter)) => shorter.to_vec(),
            None => vec![0x5e],
        };
        let other = initial(Version::V1, &other, &token);
        assert_eq!(
            tokens.validate(&token, &long_header(&other), address(), TIME),
            invalid
        );
    }
    // The clock's end: issued and checked at the last millisecond.
    let retry = tokens
        .retry(
            &mut Sequence(9),
            &long_header(&first),
            &SOURCE,
            address(),
            Duration::MAX,
            &mut output,
        )
        .unwrap();
    let token = long_packet(retry).token().to_vec();
    let next = initial(Version::V1, &SOURCE, &token);
    assert_eq!(
        tokens.validate(&token, &long_header(&next), address(), Duration::MAX),
        accepted
    );
}

#[test]
fn a_token_of_no_lifetime_or_another_server_is_refused() {
    let (_, acceptor) = providers();
    let mut none = RetryTokens::new(acceptor.clone(), &mut Sequence(1), Duration::ZERO).unwrap();
    let token = issued(&mut none, Version::V1);
    let next = initial(Version::V1, &SOURCE, &token);
    assert_eq!(
        none.validate(&token, &long_header(&next), address(), TIME),
        Err(TokenError::Invalid)
    );
    // Another server's keys, from another secret, do not open it.
    let mut first = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    let other = RetryTokens::new(acceptor, &mut Sequence(2), LIFETIME).unwrap();
    let token = issued(&mut first, Version::V1);
    let next = initial(Version::V1, &SOURCE, &token);
    let next = long_header(&next);
    assert!(first.validate(&token, &next, address(), TIME).is_ok());
    assert_eq!(
        other.validate(&token, &next, address(), TIME),
        Err(TokenError::Invalid)
    );
}

#[test]
fn an_altered_or_foreign_token_is_refused() {
    let (_, acceptor) = providers();
    let mut tokens = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    let mut token = issued(&mut tokens, Version::V1);
    let next = initial(Version::V1, &SOURCE, &token);
    let next = long_header(&next);
    for at in 0..token.len() {
        for bit in 0..8 {
            token[at] ^= 1 << bit;
            let expected = if at == 0 && bit > 0 {
                TokenError::Unrecognised
            } else {
                TokenError::Invalid
            };
            assert_eq!(
                tokens.validate(&token, &next, address(), TIME),
                Err(expected),
                "byte {at}, bit {bit}"
            );
            token[at] ^= 1 << bit;
        }
    }
    let invalid = Err(TokenError::Invalid);
    assert_eq!(
        tokens.validate(&token[..token.len() - 1], &next, address(), TIME),
        invalid
    );
    assert_eq!(
        tokens.validate(&[&token[..], &[0]].concat(), &next, address(), TIME),
        invalid
    );
    // Marked, but of a size this server's tokens never are.
    let unrecognised = Err(TokenError::Unrecognised);
    assert_eq!(
        tokens.validate(&token[..TOKEN_OVERHEAD - 1], &next, address(), TIME),
        unrecognised
    );
    assert_eq!(
        tokens.validate(&[token[0]; TOKEN_OVERHEAD + 21], &next, address(), TIME),
        unrecognised
    );
    assert_eq!(tokens.validate(b"", &next, address(), TIME), unrecognised);
    assert_eq!(
        tokens.validate(&[0; 37], &next, address(), TIME),
        unrecognised
    );
    assert_eq!(
        TokenError::Invalid.to_string(),
        "the Retry token is invalid"
    );
    assert_eq!(
        TokenError::Unrecognised.to_string(),
        "the token is not a Retry token"
    );
}

#[test]
fn the_key_changes_at_its_limit_and_the_one_before_still_opens() {
    let (_, acceptor) = providers();
    let mut tokens = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    assert_eq!(tokens.count_limit, 1 << 23, "AES-128-GCM's");
    tokens.count_limit = 2;
    // Each new key's secret is the sequence's next, as from any unpredictable source.
    let mut random = Sequence(5);
    let validate = |tokens: &RetryTokens<Acceptor>, token: &[u8]| {
        let next = initial(Version::V1, &SOURCE, token);
        tokens.validate(token, &long_header(&next), address(), TIME)
    };
    let first: Vec<_> = (0..2)
        .map(|_| issued_with(&mut tokens, &mut random, Version::V1))
        .collect();
    let second = issued_with(&mut tokens, &mut random, Version::V1);
    assert_eq!(second[0], first[0][0] ^ 1, "the other key's");
    assert_eq!(&second[1..9], [0; 8], "the first nonce");
    for token in first.iter().chain([&second]) {
        assert!(validate(&tokens, token).is_ok());
    }
    // The new key takes its limit from the provider.
    assert_eq!(tokens.count_limit, 1 << 23);
    tokens.count_limit = 2;
    let third = [(); 2].map(|()| issued_with(&mut tokens, &mut random, Version::V1));
    assert_eq!(third[1][0], first[0][0]);
    for token in &first {
        assert_eq!(validate(&tokens, token), Err(TokenError::Invalid));
    }
    assert!(validate(&tokens, &second).is_ok());
    assert!(validate(&tokens, &third[1]).is_ok());
    // A token presented under the other key, which is held, does not open.
    for token in [&second, &third[1]] {
        let mut flipped = token.clone();
        flipped[0] ^= 1;
        assert_eq!(validate(&tokens, &flipped), Err(TokenError::Invalid));
    }
    assert!(
        format!("{tokens:?}")
            .starts_with("RetryTokens { generation: 0, count: 1, count_limit: 8388608")
    );
    // A key that may seal nothing is replaced before it seals.
    tokens.count_limit = 0;
    let fourth = issued_with(&mut tokens, &mut random, Version::V1);
    assert_eq!(fourth[0], third[1][0] ^ 1);
    assert_eq!(&fourth[1..9], [0; 8]);
}

#[test]
fn a_server_refuses_to_write_an_invalid_retry() {
    let (_, acceptor) = providers();
    let mut tokens = RetryTokens::new(acceptor.clone(), &mut Sequence(1), LIFETIME).unwrap();
    let invalid = |result: io::Result<&[u8]>| {
        result.is_err_and(|error| error.kind() == io::ErrorKind::InvalidInput)
    };
    let mut output = [0; 256];
    let retry =
        |tokens: &mut RetryTokens<Acceptor>, first: &[u8], source: &[u8], output: &mut [u8]| {
            let result = tokens.retry(
                &mut Sequence(9),
                &long_header(first),
                source,
                address(),
                TIME,
                output,
            );
            invalid(result)
        };
    let first = initial(Version::V1, &ORIGINAL, b"");
    // A source that repeats the client's destination, or is too long.
    assert!(retry(&mut tokens, &first, &ORIGINAL, &mut output));
    assert!(retry(&mut tokens, &first, &[0; 21], &mut output));
    // Identifiers of the client's that are too long, and a version without Retry.
    for header in [
        raw(1, &[0; 21], &CLIENT),
        raw(1, &ORIGINAL, &[0; 21]),
        raw(0x0a0a_0a0a, &ORIGINAL, &CLIENT),
    ] {
        assert!(retry(&mut tokens, &header, &SOURCE, &mut output));
    }
    // Output without room for the prefix, the header, the token, or the tag.
    let size = PSEUDO_PACKET_PREFIX_SIZE
        + 7
        + CLIENT.len()
        + SOURCE.len()
        + TOKEN_OVERHEAD
        + ORIGINAL.len();
    for short in [
        PSEUDO_PACKET_PREFIX_SIZE - 1,
        PSEUDO_PACKET_PREFIX_SIZE + 20,
        size - 1,
        size + 15,
    ] {
        assert!(
            retry(&mut tokens, &first, &SOURCE, &mut output[..short]),
            "{short}"
        );
    }
    assert!(!retry(
        &mut tokens,
        &first,
        &SOURCE,
        &mut output[..size + 16]
    ));
    // Every attempt spent a nonce.
    assert_eq!(tokens.count, 10);
}

#[test]
fn a_provider_without_keys_or_tags_is_unsupported() {
    let (_, acceptor) = providers();
    let unsupported = |error: io::Error| error.kind() == io::ErrorKind::Unsupported;
    assert!(unsupported(
        RetryTokens::new(
            Limited::new(acceptor.clone(), 0),
            &mut Sequence(1),
            LIFETIME
        )
        .unwrap_err()
    ));
    // Keys for one token key: the Retry has no tag, and the next key cannot be made.
    let mut tokens =
        RetryTokens::new(Limited::new(acceptor, 1), &mut Sequence(1), LIFETIME).unwrap();
    let first = initial(Version::V1, &ORIGINAL, b"");
    let mut output = [0; 256];
    for count_limit in [u64::MAX, 1] {
        tokens.count_limit = count_limit;
        let error = tokens
            .retry(
                &mut Sequence(9),
                &long_header(&first),
                &SOURCE,
                address(),
                TIME,
                &mut output,
            )
            .unwrap_err();
        assert!(unsupported(error));
    }
}
