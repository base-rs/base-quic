// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Retry packets and the address-validation tokens they carry ([RFC 9000 §8.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2), [§17.2.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5)), with their integrity tags ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8)).
//!
//! A server that validates a client's address before keeping any state for it answers the client's first Initial packet with a Retry, through [`RetryTokens::retry`], sending at most one for each datagram. The Retry carries a token and a new destination identifier of the server's choice. The client checks the Retry through [`verify`], accepting at most one for each connection attempt and none once an Initial packet from the server has opened; that rule is the connection's. It then replaces its Initial keys with those for the new identifier ([`Crypto::replace_initial_keys`](crate::crypto::Crypto::replace_initial_keys)), and sends its ClientHello again, keeping its packet numbers, in Initial packets to that identifier that carry the token. The server checks the token through [`RetryTokens::validate`], which gives back the client's original destination identifier, for its `original_destination_connection_id` transport parameter, and the client checks that and `retry_source_connection_id` through [`check_server_connection_ids`](crate::transport_parameters::TransportParameters::check_server_connection_ids).
//!
//! # Tokens
//!
//! A token is sealed with an AEAD key that only the server holds: the payload key of the provider's Initial keys for a random secret of [`SECRET_SIZE`] bytes, given in place of a connection identifier. Initial keys come from HKDF over that input, so a secret one yields a secret key, and the provider's AEAD protects tokens without another interface. The token holds, in order:
//!
//! - a byte that marks it as a Retry token, in its seven high bits, and names the key that sealed it, in its low bit;
//! - the 64-bit count of tokens the key sealed before it, which is the AEAD's nonce;
//! - sealed: the time it was issued, in milliseconds since the Unix epoch, and the client's original destination identifier;
//! - the AEAD's tag.
//!
//! The associated data binds the token to the QUIC version, the client's address and port, and the identifier the server chose, to which the client sends its next Initial packets. The AEAD binds its nonce itself, and the format byte chooses the key, so neither needs to be associated data. A token of 33 to 53 bytes results.
//!
//! The key changes after sealing as many tokens as its confidentiality limit allows, 2²³ for AES-128-GCM, which Initial keys always use. Tokens sealed under the key before it are still accepted, and older ones are not. The secret is not kept, so tokens do not outlive the [`RetryTokens`] that issued them, and servers that share clients do not accept each other's.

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

/// The largest Retry packet [`verify`] checks, in bytes: the largest UDP payload of a 1500-byte IPv4 path. A server's Retry carries one token, which for this module's servers is at most 53 bytes; a larger Retry fails to verify.
pub const RETRY_SIZE_LIMIT: usize = 1472;

/// The size of the secret a [`RetryTokens`] key is derived from, in bytes.
pub const SECRET_SIZE: usize = 32;

/// The high bits of a Retry token's first byte, an arbitrary value; the low bit names the key.
const RETRY_FORMAT: u8 = 0x52;

/// The size of the format byte and the nonce, which a token carries in the clear.
const PREFIX_SIZE: usize = 9;

/// The size of the issue time in a token's plaintext.
const TIME_SIZE: usize = 8;

/// The size of a token whose original destination identifier is empty.
const TOKEN_OVERHEAD: usize = PREFIX_SIZE + TIME_SIZE + TAG_SIZE;

/// The size of the associated data at most: the version, the address and port, and the identifier the server chose, which ends it, so that its size needs no field.
const ASSOCIATED_DATA_SIZE_LIMIT: usize = 4 + ADDRESS_SIZE + ConnectionId::SIZE_LIMIT;

/// The size of an address and port in the associated data: an IPv6 address, with IPv4 addresses mapped into it, and the port.
const ADDRESS_SIZE: usize = 18;

/// Whether a client accepts `packet` as a Retry answering its Initial packets to `original_destination`: it is a Retry whose integrity tag the provider computes the same ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8)), its source identifier differs from `original_destination` ([RFC 9000 §17.2.5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.1)), and it is at most [`RETRY_SIZE_LIMIT`] bytes. [`LongPacket::parse`] has already refused a Retry without a token.
///
/// The packet is copied after the identifier on the stack, since the provider computes the tag over the two together. The tag's key is public, so comparing it reveals nothing secret.
///
/// # Errors
///
/// `Unsupported` if the provider computes no Retry tags, or cannot run QUIC.
pub fn verify<C: QuicConnect>(
    provider: &C,
    original_destination: &[u8],
    packet: &LongPacket<'_>,
) -> io::Result<bool> {
    let Some(tag) = packet.integrity_tag() else {
        return Ok(false);
    };
    let bytes = packet.packet();
    if packet.header().source() == original_destination
        || original_destination.len() > ConnectionId::SIZE_LIMIT
        || bytes.len() > RETRY_SIZE_LIMIT
    {
        return Ok(false);
    }
    let version = tls_version(packet.version()).expect("LongPacket parses only versions 1 and 2");
    let protected = &bytes[..bytes.len() - RETRY_INTEGRITY_TAG_SIZE];
    let mut pseudo_packet = [0; PSEUDO_PACKET_PREFIX_SIZE + RETRY_SIZE_LIMIT];
    let start = PSEUDO_PACKET_PREFIX_SIZE - 1 - original_destination.len();
    pseudo_packet[start] = original_destination.len() as u8;
    pseudo_packet[start + 1..PSEUDO_PACKET_PREFIX_SIZE].copy_from_slice(original_destination);
    let end = PSEUDO_PACKET_PREFIX_SIZE + protected.len();
    pseudo_packet[PSEUDO_PACKET_PREFIX_SIZE..end].copy_from_slice(protected);
    Ok(provider.retry_integrity_tag(version, &pseudo_packet[start..end])? == *tag)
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
    /// The tokens the current key has sealed, the nonce of the next, and how many it may seal.
    count: u64,
    count_limit: u64,
    /// How long after it is issued a token is accepted.
    lifetime: Duration,
}

impl<A: QuicAccept> RetryTokens<A> {
    /// Keys for tokens that `provider`'s AEAD seals, under secrets from `random`, accepted for `lifetime` after they are issued; `provider` also computes the Retry tags. Clients return a Retry token after a round trip, so a few seconds is enough ([RFC 9000 §8.1.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.4)).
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
            lifetime,
        })
    }

    /// Writes into `output` a Retry answering `initial`, the long header of a client's Initial packet from `address` at the wall-clock `time` since the Unix epoch, returning the Retry, which starts [`PSEUDO_PACKET_PREFIX_SIZE`] bytes into `output`: the bytes before it hold the pseudo-packet's prefix, so that the provider computes the tag without a copy. The Retry's source identifier is `source`, the server's choice, to which the client sends its next Initial packets, and its unused bits come from `random`, as does the next key's secret once the current key has sealed as many tokens as it may.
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
        if self.count == self.count_limit {
            let next = token_key(&self.provider, random)?;
            self.count_limit = next.confidentiality_limit();
            self.previous = Some(std::mem::replace(&mut self.current, next));
            self.generation ^= 1;
            self.count = 0;
        }
        let mut unused_bits = [0];
        random.fill(&mut unused_bits);
        let fields = RetryFields {
            version: initial.version(),
            destination: initial.source(),
            source,
            unused_bits: unused_bits[0] & 0x0f,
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
                let issued = u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
                token[PREFIX_SIZE..PREFIX_SIZE + TIME_SIZE].copy_from_slice(&issued.to_be_bytes());
                token[PREFIX_SIZE + TIME_SIZE..size - TAG_SIZE]
                    .copy_from_slice(original_destination);
                let (associated_data, length) = associated_data(fields.version, address, source);
                key.seal_in_place(nonce, &associated_data[..length], &mut token[PREFIX_SIZE..])
                    .expect(
                        "a key refuses only payloads shorter than its tag or over its size limit",
                    );
                Some(size)
            },
        )
    }

    /// Checks `token`, from a client's Initial packet whose long header is `initial`, from `address` at the wall-clock `time` since the Unix epoch, returning the client's original destination identifier if this server issued it, under its current key or the one before, to that address for that version and destination identifier, and it was issued less than its lifetime before `time`. A token issued after `time`, as when the clock stepped back, is accepted.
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
        if !(TOKEN_OVERHEAD..=TOKEN_OVERHEAD + ConnectionId::SIZE_LIMIT).contains(&token.len()) {
            return Err(TokenError::Invalid);
        }
        let key = if format & 1 == self.generation {
            &self.current
        } else {
            self.previous.as_ref().ok_or(TokenError::Invalid)?
        };
        let (prefix, sealed) = token.split_at(PREFIX_SIZE);
        let nonce = u64::from_be_bytes(prefix[1..].try_into().expect("the nonce is 8 bytes"));
        let (associated_data, length) =
            associated_data(initial.version(), address, initial.destination());
        let mut buffer = [0; TIME_SIZE + ConnectionId::SIZE_LIMIT + TAG_SIZE];
        let buffer = &mut buffer[..sealed.len()];
        buffer.copy_from_slice(sealed);
        let plaintext = key
            .open_in_place(nonce, &associated_data[..length], buffer)
            .map_err(|_| TokenError::Invalid)?;
        let (issued, original_destination) = plaintext.split_at(TIME_SIZE);
        let issued = Duration::from_millis(u64::from_be_bytes(
            issued.try_into().expect("the time is 8 bytes"),
        ));
        if time.saturating_sub(issued) >= self.lifetime {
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
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// Why a server does not accept a token from a client's Initial packet.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TokenError {
    /// The token is not marked as a Retry token: it may come from another server, or from a `NEW_TOKEN` frame. The server proceeds as for an Initial packet without a token ([RFC 9000 §8.1.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.3)), with a Retry if it validates addresses.
    Unrecognised,
    /// The token is marked as a Retry token, but is not one to accept: altered, sealed under a key this server no longer holds, returned from another address or for another version or destination identifier, or past its lifetime. The client accepts no second Retry, so the server closes the connection with `INVALID_TOKEN` ([RFC 9000 §8.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2)).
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

/// The associated data of a token: the version, the address and port, and the identifier the server chose, returned with its size.
fn associated_data(
    version: Version,
    address: SocketAddr,
    destination: &[u8],
) -> ([u8; ASSOCIATED_DATA_SIZE_LIMIT], usize) {
    let mut data = [0; ASSOCIATED_DATA_SIZE_LIMIT];
    data[..4].copy_from_slice(&version.0.to_be_bytes());
    let ip = match address {
        SocketAddr::V4(address) => address.ip().to_ipv6_mapped(),
        SocketAddr::V6(address) => *address.ip(),
    };
    data[4..20].copy_from_slice(&ip.octets());
    data[20..4 + ADDRESS_SIZE].copy_from_slice(&address.port().to_be_bytes());
    let at = 4 + ADDRESS_SIZE;
    data[at..at + destination.len()].copy_from_slice(destination);
    (data, at + destination.len())
}

/// Writes a Retry with `fields` into `output`, after [`PSEUDO_PACKET_PREFIX_SIZE`] bytes that take the pseudo-packet's prefix for `original_destination`, with the token `token` writes into the slice it is given, returning its size, and the provider's integrity tag; returns the Retry.
fn assemble<'o, A: QuicAccept>(
    provider: &A,
    fields: &RetryFields<'_>,
    original_destination: &[u8],
    output: &'o mut [u8],
    token: impl FnOnce(&mut [u8]) -> Option<usize>,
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
    let token_size = token(&mut packet[header_size..]).ok_or_else(invalid)?;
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
