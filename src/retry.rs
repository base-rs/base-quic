// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Retry packets and the address-validation tokens they carry ([RFC 9000 §8.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2), [§17.2.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5)), with their integrity tags ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8)).
//!
//! A server that validates a client's address before keeping any state for it answers the client's first Initial packet with a Retry, through [`RetryTokens::retry`]. The Retry carries a token and a new destination identifier of the server's choice. The client checks the Retry through [`verify`], then replaces its Initial keys with those for the new identifier ([`Crypto::replace_initial_keys`](crate::crypto::Crypto::replace_initial_keys)), and sends its ClientHello again, keeping its packet numbers and its source identifier, in Initial packets to that identifier that carry the token. The server checks the token through [`RetryTokens::validate`], which gives back the client's original destination identifier. The server sends that identifier as its `original_destination_connection_id` transport parameter, and the destination identifier of the client's new Initial packets as its `retry_source_connection_id`; the client checks both through [`check_server_connection_ids`](crate::transport_parameters::TransportParameters::check_server_connection_ids).
//!
//! Some rules are the caller's, since they span packets: a server sends at most one Retry for each datagram it receives, and a client accepts at most one Retry for each connection attempt, and none once an Initial packet from the server has opened ([RFC 9000 §17.2.5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.1), [§17.2.5.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.2)).
//!
//! # Tokens
//!
//! A token is sealed with an AEAD key that only the server holds: the payload key of the provider's Initial keys for a random secret of [`SECRET_SIZE`] bytes, given in place of a connection identifier. Initial keys come from HKDF over that input, so a secret one yields a secret key, and the provider's AEAD protects tokens without another interface. The token holds, in order:
//!
//! - a byte that marks it as a Retry token, in its seven high bits, and names the key that sealed it, in its low bit;
//! - the 64-bit count of nonces the key spent before it, which is the AEAD's nonce;
//! - sealed: the time it was issued, in milliseconds, and the client's original destination identifier;
//! - the AEAD's tag.
//!
//! The associated data binds the token to the QUIC version, the client's address and port, and the identifier the server chose, to which the client sends its next Initial packets. A token of 33 to 53 bytes results. The client's source identifier is not bound: the client must not change it after a Retry ([RFC 9000 §17.2.5.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.2)), but a server need not check it, and binding it would add to the associated data of every seal and open for no requirement.
//!
//! The key changes after sealing as many tokens as its confidentiality limit allows, 2²³ for AES-128-GCM, which Initial keys always use ([RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2)). Its integrity limit, 2⁵² forgeries, is out of reach, so tokens that fail to open are not counted. Tokens sealed under the key before it are still accepted, and older ones are not. The secret is not kept, so tokens do not outlive the [`RetryTokens`] that issued them, and servers that share clients do not accept each other's; for the same reason, time is the caller's monotonic clock, which no step of the wall clock moves. A token is accepted within its lifetime either side of the time it was issued, so that callers whose clocks lag one another's by less than the lifetime agree on tokens returned within the lifetime less that lag, and a replayed token is accepted for at most twice its lifetime.
//!
//! ## Why the token's prefix and the identifiers' sizes are not associated data
//!
//! An AEAD authenticates the associated data and the ciphertext as whole strings, their sizes included; AES-GCM does so through its final block, which holds both sizes. The associated data is a fixed 22 bytes followed by the server's identifier, so its size fixes where that identifier ends; the ciphertext is a fixed 8 bytes followed by the original destination identifier, so the token's size fixes that one. Truncating, extending or moving bytes between the two is a forgery. The associated data is rebuilt from the Initial header the server parsed, never read from the token.
//!
//! The prefix needs no authentication of its own. The nonce becomes the AEAD's as the IV exclusive-or'd with the count, over all 64 bits for the default provider, so a changed nonce is a forgery under the same key; a provider that used only the 62 bits of a packet number ([RFC 9001 §5.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.3)) would leave the top two malleable, which changes nothing the token holds, and no two issued counts alias, since every count stays below the key's confidentiality limit, and no server issues 2⁶² tokens. The generation bit only chooses between two keys from independent secrets, so a token presented under the other one is a forgery too, even two rotations later, when the bit names a newer key; only a random source that repeated a secret would make the bit malleable. The high bits are refused before any key is used.

use crate::protection::{TAG_SIZE, tls_version};
use crate::tls::{PacketKey, QuicAccept, QuicConnect, QuicSession, Version as TlsVersion};
use crate::wire::{
    ConnectionId, LongHeader, LongPacket, RETRY_INTEGRITY_TAG_SIZE, RandomSource, RetryFields,
    Version,
};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

#[cfg(test)]
mod tests;

/// The most bytes that precede a Retry packet in its pseudo-packet: the size of the client's original destination identifier, and the identifier ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8)).
pub const PSEUDO_PACKET_PREFIX_SIZE: usize = 1 + ConnectionId::SIZE_LIMIT;

/// The largest Retry packet [`verify`] checks, in bytes: the largest UDP payload of a 1500-byte IPv4 path. A server's Retry carries one token, which for this module's servers is at most 53 bytes; a Retry larger than this limit fails to verify.
pub const RETRY_SIZE_LIMIT: usize = 1472;

/// The size of the secret a [`RetryTokens`] key is derived from, in bytes: the longest connection identifier, which is what a provider derives Initial keys from.
pub const SECRET_SIZE: usize = ConnectionId::SIZE_LIMIT;

/// The high bits of a Retry token's first byte, an arbitrary value; the low bit names the key.
const RETRY_FORMAT: u8 = 0x52;

/// The size of the format byte and the nonce, which a token carries in the clear.
const PREFIX_SIZE: usize = 9;

/// The size of the issue time in a token's plaintext.
const TIME_SIZE: usize = 8;

/// The size of a token whose original destination identifier is empty.
const TOKEN_OVERHEAD: usize = PREFIX_SIZE + TIME_SIZE + TAG_SIZE;

/// The size of an address and port in the associated data: an IPv6 address, with IPv4 addresses mapped into it, and the port.
const ADDRESS_SIZE: usize = 18;

/// The size of the associated data at most: the version, the address and port, and the identifier the server chose, which ends it, so that its size needs no field.
const ASSOCIATED_DATA_SIZE_LIMIT: usize = 4 + ADDRESS_SIZE + ConnectionId::SIZE_LIMIT;

/// Whether a client of `version` accepts `packet` as a Retry answering its Initial packets to `original_destination`: it is a Retry of `version` ([RFC 9369 §4.1](https://www.rfc-editor.org/rfc/rfc9369.html#section-4.1)) whose integrity tag the provider computes the same ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8)), its source identifier differs from `original_destination` ([RFC 9000 §17.2.5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.1)), and it is at most [`RETRY_SIZE_LIMIT`] bytes. [`LongPacket::parse`] has already refused a Retry without a token.
///
/// The packet is copied after the identifier into a zeroed buffer on the stack, since the provider computes the tag over the two together; zeroing it is cheap beside the tag, which every Retry the client receives costs. The tags are compared in constant time, so that an attacker who forges Retry packets without seeing the client's Initial learns nothing of the tag from how long a refusal takes.
///
/// # Errors
///
/// `Unsupported` if the provider computes no Retry tags, or cannot run QUIC.
pub fn verify<C: QuicConnect>(
    provider: &C,
    version: Version,
    original_destination: &[u8],
    packet: &LongPacket<'_>,
) -> io::Result<bool> {
    let Some(tag) = packet.integrity_tag() else {
        return Ok(false);
    };
    let bytes = packet.packet();
    if packet.version() != version
        || packet.header().source() == original_destination
        || original_destination.len() > ConnectionId::SIZE_LIMIT
        || bytes.len() > RETRY_SIZE_LIMIT
    {
        return Ok(false);
    }
    let tls = tls_version(version).expect("LongPacket parses only versions 1 and 2");
    let protected = &bytes[..bytes.len() - RETRY_INTEGRITY_TAG_SIZE];
    let mut pseudo_packet =
        [0; PSEUDO_PACKET_PREFIX_SIZE + RETRY_SIZE_LIMIT - RETRY_INTEGRITY_TAG_SIZE];
    let start = PSEUDO_PACKET_PREFIX_SIZE - 1 - original_destination.len();
    pseudo_packet[start] = original_destination.len() as u8;
    pseudo_packet[start + 1..PSEUDO_PACKET_PREFIX_SIZE].copy_from_slice(original_destination);
    let end = PSEUDO_PACKET_PREFIX_SIZE + protected.len();
    pseudo_packet[PSEUDO_PACKET_PREFIX_SIZE..end].copy_from_slice(protected);
    let computed = provider.retry_integrity_tag(tls, &pseudo_packet[start..end])?;
    Ok(equal_in_constant_time(&computed, tag))
}

/// Whether `a` and `b` are equal, in a time that does not depend on where they differ.
fn equal_in_constant_time(a: &[u8; TAG_SIZE], b: &[u8; TAG_SIZE]) -> bool {
    let difference = a
        .iter()
        .zip(b)
        .fold(0, |difference, (a, b)| difference | (a ^ b));
    std::hint::black_box(difference) == 0
}

/// The payload key of a [`QuicAccept`] provider's sessions.
type TokenKey<A> = <<A as QuicAccept>::Session as QuicSession>::PacketKey;

/// A server's keys for Retry tokens, which issues the Retry packets that carry them and checks them when clients return them.
pub struct RetryTokens<A: QuicAccept> {
    /// The provider whose AEAD seals tokens and which computes Retry tags.
    provider: A,
    /// The key that seals tokens, and the one before it, which still opens them.
    current: TokenKey<A>,
    previous: Option<TokenKey<A>>,
    /// The low bit of the format byte of the current key's tokens.
    generation: u8,
    /// The nonces the current key has spent, which is the next one, and how many it may spend.
    count: u64,
    count_limit: u64,
    /// How long after it is issued a token is accepted, in milliseconds, the unit of its issue time.
    lifetime: u64,
}

impl<A: QuicAccept> RetryTokens<A> {
    /// Keys for tokens that `provider`'s AEAD seals, under secrets from `random`, accepted for `lifetime` either side of when they were issued, rounded down to whole milliseconds; `provider` also computes the Retry tags. Clients return a Retry token after a round trip, so a few seconds is enough ([RFC 9000 §8.1.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.4)).
    ///
    /// `random` must be unpredictable, such as the operating system's, since anyone who could predict a secret could forge tokens for any address.
    ///
    /// # Errors
    ///
    /// `Unsupported` if the provider cannot run QUIC.
    pub fn new(
        provider: A,
        random: &mut impl RandomSource,
        lifetime: Duration,
    ) -> io::Result<Self> {
        let current = token_key(&provider, random)?;
        Ok(Self {
            provider,
            count_limit: current.confidentiality_limit(),
            current,
            previous: None,
            generation: 0,
            count: 0,
            lifetime: milliseconds(lifetime),
        })
    }

    /// The provider, whose AEAD seals the tokens and which computes Retry tags.
    pub fn provider(&self) -> &A {
        &self.provider
    }

    /// Writes into `output` a Retry answering `initial`, the long header of a client's Initial packet from `address`, returning the Retry, which starts [`PSEUDO_PACKET_PREFIX_SIZE`] bytes into `output`: the bytes before it hold the pseudo-packet's prefix, so that the provider computes the tag without a copy. The Retry's source identifier is `source`, the server's choice, to which the client sends its next Initial packets, and its unused bits are four of the token's tag.
    ///
    /// `time` is the caller's monotonic clock, as a duration since an epoch that stays the same for the life of these keys, such as when they were made; callers that share these keys share the clock, and may lag one another by less than the lifetime. `random` gives the next key's secret once the current key has sealed as many tokens as it may, and must be unpredictable, as for [`new`](Self::new).
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `source` is `initial`'s destination identifier, which a Retry must not repeat, either identifier is longer than [`ConnectionId::SIZE_LIMIT`], `initial` is not of version 1 or 2, or `output` is too short. `Unsupported` if the provider computes no Retry tags, or cannot run QUIC.
    pub fn retry<'o>(
        &mut self,
        random: &mut impl RandomSource,
        initial: &LongHeader<'_>,
        source: &[u8],
        address: SocketAddr,
        time: Duration,
        output: &'o mut [u8],
    ) -> io::Result<&'o [u8]> {
        if self.count >= self.count_limit {
            let next = token_key(&self.provider, random)?;
            self.count_limit = next.confidentiality_limit();
            self.previous = Some(std::mem::replace(&mut self.current, next));
            self.generation ^= 1;
            self.count = 0;
        }
        let fields = RetryFields {
            version: initial.version(),
            destination: initial.source(),
            source,
            unused_bits: 0,
        };
        let original_destination = initial.destination();
        // A nonce is spent whether or not the Retry is written, so that none is used twice.
        let nonce = self.count;
        self.count += 1;
        let key = &self.current;
        let generation = self.generation;
        assemble(
            &self.provider,
            &fields,
            original_destination,
            output,
            |output| {
                let size = TOKEN_OVERHEAD + original_destination.len();
                let token = output.get_mut(..size)?;
                token[0] = RETRY_FORMAT | generation;
                token[1..PREFIX_SIZE].copy_from_slice(&nonce.to_be_bytes());
                let issued = milliseconds(time);
                token[PREFIX_SIZE..PREFIX_SIZE + TIME_SIZE].copy_from_slice(&issued.to_be_bytes());
                token[PREFIX_SIZE + TIME_SIZE..size - TAG_SIZE]
                    .copy_from_slice(original_destination);
                let mut buffer = [0; ASSOCIATED_DATA_SIZE_LIMIT];
                let associated_data = associated_data(&mut buffer, fields.version, address, source);
                key.seal_in_place(nonce, associated_data, &mut token[PREFIX_SIZE..])
                    .expect(
                        "a key refuses only payloads shorter than its tag or over its size limit",
                    );
                // The unused bits are arbitrary (RFC 9000 §17.2.5): four of the tag's, which look random to anyone without the key, cost no call to a random source, and repeat what the Retry already shows.
                Some((size, token[size - 1] & 0x0f))
            },
        )
    }

    /// Checks `token`, from a client's Initial packet whose long header is `initial`, from `address` at `time` on the caller's monotonic clock, as for [`retry`](Self::retry). Returns the client's original destination identifier if this server issued it, under its current key or the one before, to that address for that version and destination identifier, less than its lifetime before or after `time`.
    ///
    /// The checks that can fail on a token's secret contents run after the AEAD authenticates it, so that timing shows only whether it did.
    ///
    /// # Errors
    ///
    /// [`TokenError`] if the token is not one to accept.
    pub fn validate(
        &self,
        token: &[u8],
        initial: &LongHeader<'_>,
        address: SocketAddr,
        time: Duration,
    ) -> Result<ConnectionId, TokenError> {
        let Some(&format) = token.first() else {
            return Err(TokenError::Unrecognised);
        };
        if format & !1 != RETRY_FORMAT {
            return Err(TokenError::Unrecognised);
        }
        // A marked token of another size is not one this server issued.
        if !(TOKEN_OVERHEAD..=TOKEN_OVERHEAD + ConnectionId::SIZE_LIMIT).contains(&token.len()) {
            return Err(TokenError::Unrecognised);
        }
        let key = if format & 1 == self.generation {
            &self.current
        } else {
            self.previous.as_ref().ok_or(TokenError::Invalid)?
        };
        let (prefix, sealed) = token.split_at(PREFIX_SIZE);
        let nonce = u64::from_be_bytes(prefix[1..].try_into().expect("the nonce is 8 bytes"));
        let mut associated_data_buffer = [0; ASSOCIATED_DATA_SIZE_LIMIT];
        let associated_data = associated_data(
            &mut associated_data_buffer,
            initial.version(),
            address,
            initial.destination(),
        );
        let mut buffer = [0; TIME_SIZE + ConnectionId::SIZE_LIMIT + TAG_SIZE];
        let buffer = &mut buffer[..sealed.len()];
        buffer.copy_from_slice(sealed);
        let plaintext = key
            .open_in_place(nonce, associated_data, buffer)
            .map_err(|_| TokenError::Invalid)?;
        let (issued, original_destination) = plaintext.split_at(TIME_SIZE);
        let issued = u64::from_be_bytes(issued.try_into().expect("the time is 8 bytes"));
        if milliseconds(time).abs_diff(issued) >= self.lifetime {
            return Err(TokenError::Invalid);
        }
        Ok(ConnectionId::new(original_destination)
            .expect("the token's size bounds the identifier to 20 bytes"))
    }
}

impl<A: QuicAccept> fmt::Debug for RetryTokens<A> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RetryTokens")
            .field("generation", &self.generation)
            .field("count", &self.count)
            .field("count_limit", &self.count_limit)
            .field("lifetime", &Duration::from_millis(self.lifetime))
            .finish_non_exhaustive()
    }
}

/// Why a server does not accept a token from a client's Initial packet.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TokenError {
    /// The token is not marked as a Retry token, or is not of a size this server's are: it may come from another server, or from a `NEW_TOKEN` frame. The server proceeds as for an Initial packet without a token ([RFC 9000 §8.1.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.3)), with a Retry if it validates addresses. Tokens this crate issues in `NEW_TOKEN` frames will carry another mark.
    Unrecognised,
    /// The token is marked as a Retry token, but is not one to accept: altered, sealed under a key this server no longer holds, returned from another address or for another version or destination identifier, or outside its lifetime. The client accepts no second Retry, so the server closes the connection with `INVALID_TOKEN` ([RFC 9000 §8.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2)). Of the tokens of 33 to 53 bytes that other servers issue, about one in 128 carries the mark by chance, and is refused so.
    Invalid,
}

impl fmt::Display for TokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            TokenError::Unrecognised => "the token is not a Retry token",
            TokenError::Invalid => "the Retry token is invalid",
        })
    }
}

impl std::error::Error for TokenError {}

/// A new token key: the payload key of `provider`'s Initial keys for a secret from `random`.
fn token_key<A: QuicAccept>(
    provider: &A,
    random: &mut impl RandomSource,
) -> io::Result<TokenKey<A>> {
    let mut secret = [0; SECRET_SIZE];
    random.fill(&mut secret);
    Ok(provider.initial_keys(TlsVersion::V1, &secret)?.local.packet)
}

/// `time` in whole milliseconds, saturating past `u64::MAX` of them, some 584 million years.
fn milliseconds(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// Writes the associated data of a token into `data`, returning it: the version, the address and port, and the identifier the server chose.
#[inline]
fn associated_data<'d>(
    data: &'d mut [u8; ASSOCIATED_DATA_SIZE_LIMIT],
    version: Version,
    address: SocketAddr,
    destination: &[u8],
) -> &'d [u8] {
    data[..4].copy_from_slice(&version.0.to_be_bytes());
    let ip = match address {
        SocketAddr::V4(address) => address.ip().to_ipv6_mapped(),
        SocketAddr::V6(address) => *address.ip(),
    };
    data[4..20].copy_from_slice(&ip.octets());
    data[20..4 + ADDRESS_SIZE].copy_from_slice(&address.port().to_be_bytes());
    let at = 4 + ADDRESS_SIZE;
    data[at..at + destination.len()].copy_from_slice(destination);
    &data[..at + destination.len()]
}

/// Writes a Retry with `fields` into `output`, after [`PSEUDO_PACKET_PREFIX_SIZE`] bytes that take the pseudo-packet's prefix for `original_destination`, with the token `token` writes into the slice it is given, returning its size and unused bits to add to the first byte, and the provider's integrity tag; returns the Retry.
fn assemble<'o, A: QuicAccept>(
    provider: &A,
    fields: &RetryFields<'_>,
    original_destination: &[u8],
    output: &'o mut [u8],
    token: impl FnOnce(&mut [u8]) -> Option<(usize, u8)>,
) -> io::Result<&'o [u8]> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let version = tls_version(fields.version).ok_or_else(invalid)?;
    if fields.source == original_destination
        || original_destination.len() > ConnectionId::SIZE_LIMIT
    {
        return Err(invalid());
    }
    let packet = output
        .get_mut(PSEUDO_PACKET_PREFIX_SIZE..)
        .ok_or_else(invalid)?;
    let header_size = fields.encode(packet).ok_or_else(invalid)?;
    let (token_size, unused_bits) = token(&mut packet[header_size..]).ok_or_else(invalid)?;
    packet[0] |= unused_bits & 0x0f;
    let end = PSEUDO_PACKET_PREFIX_SIZE + header_size + token_size;
    if output.len() < end + RETRY_INTEGRITY_TAG_SIZE {
        return Err(invalid());
    }
    let start = PSEUDO_PACKET_PREFIX_SIZE - 1 - original_destination.len();
    output[start] = original_destination.len() as u8;
    output[start + 1..PSEUDO_PACKET_PREFIX_SIZE].copy_from_slice(original_destination);
    let tag = provider.retry_integrity_tag(version, &output[start..end])?;
    output[end..end + RETRY_INTEGRITY_TAG_SIZE].copy_from_slice(&tag);
    Ok(&output[PSEUDO_PACKET_PREFIX_SIZE..end + RETRY_INTEGRITY_TAG_SIZE])
}
