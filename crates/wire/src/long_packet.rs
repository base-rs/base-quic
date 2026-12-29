// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The fields of QUIC version 1 and 2 packets that header protection leaves readable ([RFC 9000 §17](https://www.rfc-editor.org/rfc/rfc9000.html#section-17), [RFC 9369 §3.2](https://www.rfc-editor.org/rfc/rfc9369.html#section-3.2)): a long header's type, token and length, which bound the packet within its datagram, and the layout a sender writes.

use crate::{ConnectionId, LongHeader, LongPacketType, VarInt, Version};
use core::fmt;

/// The size of a Retry packet's integrity tag, in bytes ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8)).
pub const RETRY_INTEGRITY_TAG_SIZE: usize = 16;

/// The size a sender writes the Length field in, so that it can fill it once the payload is sealed: two bytes, for up to 16383 bytes of packet number and payload.
const LENGTH_FIELD_SIZE: usize = 2;

/// The largest Length a two-byte field holds.
const LENGTH_LIMIT: u16 = (1 << 14) - 1;

/// The least Length of a protected packet, in bytes: header protection samples 16 bytes starting 4 after the packet number's start, and a receiver discards a packet too short for its sample ([RFC 9001 §5.4.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.2)).
const LENGTH_LOWER_LIMIT: u64 = 20;

/// The largest token a sender writes, in bytes: more than any datagram holds.
const TOKEN_SIZE_LIMIT: usize = u16::MAX as usize;

/// The Length field for `size`, at most [`LENGTH_LIMIT`], as a two-byte variable-length integer.
fn length_field(size: u16) -> [u8; LENGTH_FIELD_SIZE] {
    (0x4000 | size).to_be_bytes()
}

/// The fixed bit of the first octet, which senders set unless the peer advertised `grease_quic_bit` ([RFC 9287](https://www.rfc-editor.org/rfc/rfc9287.html)).
const FIXED_BIT: u8 = 0x40;

/// A QUIC version 1 or 2 long-header packet, bounded within its datagram, with its packet number and payload still protected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongPacket<'a> {
    header: LongHeader<'a>,
    packet_type: LongPacketType,
    /// Where the token starts, from the first octet.
    token_at: usize,
    /// The token's size, in bytes.
    token_size: usize,
    /// Where the packet number starts, or for Retry the integrity tag.
    protected_at: usize,
    /// The packet's size, in bytes, from the first octet to the end of its payload or integrity tag.
    size: usize,
}

impl<'a> LongPacket<'a> {
    /// Reads the fields after `header`'s version-independent ones: an Initial packet's token, a Retry packet's token and integrity tag, and the Length field of every type but Retry, which bounds the packet so that coalesced packets after it can be read from [`rest`](Self::rest).
    ///
    /// It does not check the fixed bit, which an endpoint that did not advertise `grease_quic_bit` must find set ([`has_fixed_bit`](Self::has_fixed_bit)), nor the reserved bits and packet number size, which header protection hides.
    ///
    /// # Errors
    ///
    /// - [`LongPacketError::UnsupportedVersion`] if the version is not 1 or 2.
    /// - [`LongPacketError::ConnectionIdTooLong`] if an identifier exceeds [`ConnectionId::SIZE_LIMIT`].
    /// - [`LongPacketError::Truncated`] if a variable-length field is cut off, the token or the length the Length field states runs past the bytes parsed, or a Retry packet is shorter than its integrity tag.
    /// - [`LongPacketError::TooShort`] if the Length field states fewer than 20 bytes, too few for header protection's sample, so that a sample taken at [`packet_number_offset`](Self::packet_number_offset) + 4 always lies within [`packet`](Self::packet).
    /// - [`LongPacketError::EmptyRetryToken`] for a Retry packet without a token, which a client must discard ([RFC 9000 §17.2.5.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.2)).
    pub fn parse(header: LongHeader<'a>) -> Result<Self, LongPacketError> {
        let packet_type = header
            .packet_type()
            .ok_or(LongPacketError::UnsupportedVersion)?;
        if header.destination().len() > ConnectionId::SIZE_LIMIT
            || header.source().len() > ConnectionId::SIZE_LIMIT
        {
            return Err(LongPacketError::ConnectionIdTooLong);
        }
        let packet = header.packet();
        let mut at = header.header_size();
        if packet_type == LongPacketType::Retry {
            let size = packet.len();
            let protected_at = size
                .checked_sub(RETRY_INTEGRITY_TAG_SIZE)
                .filter(|&protected_at| protected_at >= at)
                .ok_or(LongPacketError::Truncated)?;
            if protected_at == at {
                return Err(LongPacketError::EmptyRetryToken);
            }
            return Ok(Self {
                header,
                packet_type,
                token_at: at,
                token_size: protected_at - at,
                protected_at,
                size,
            });
        }
        let (token_at, token_size) = if packet_type == LongPacketType::Initial {
            let (token_size, field_size) =
                VarInt::decode(&packet[at..]).ok_or(LongPacketError::Truncated)?;
            let token_at = at + field_size;
            let token_size = remaining_within(token_size, packet.len() - token_at)?;
            at = token_at + token_size;
            (token_at, token_size)
        } else {
            (at, 0)
        };
        let (length, field_size) =
            VarInt::decode(&packet[at..]).ok_or(LongPacketError::Truncated)?;
        if length.value() < LENGTH_LOWER_LIMIT {
            return Err(LongPacketError::TooShort);
        }
        let protected_at = at + field_size;
        let size = protected_at + remaining_within(length, packet.len() - protected_at)?;
        Ok(Self {
            header,
            packet_type,
            token_at,
            token_size,
            protected_at,
            size,
        })
    }

    /// The version-independent header.
    #[inline]
    pub fn header(&self) -> &LongHeader<'a> {
        &self.header
    }

    /// The packet's type.
    #[inline]
    pub fn packet_type(&self) -> LongPacketType {
        self.packet_type
    }

    /// The version, 1 or 2.
    #[inline]
    pub fn version(&self) -> Version {
        self.header.version()
    }

    /// Whether the first octet's fixed bit is set, as it must be unless the receiver advertised `grease_quic_bit` ([RFC 9000 §17.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2), [RFC 9287 §3](https://www.rfc-editor.org/rfc/rfc9287.html#section-3)).
    #[inline]
    pub fn has_fixed_bit(&self) -> bool {
        self.header.first_octet() & FIXED_BIT != 0
    }

    /// The token: an Initial packet's address-validation token, empty if it has none, a Retry packet's Retry token, and empty for other types.
    #[inline]
    pub fn token(&self) -> &'a [u8] {
        &self.header.packet()[self.token_at..self.token_at + self.token_size]
    }

    /// Where the packet number starts, in bytes from the first octet, from which header protection counts its sample's offset: the sample starts 4 bytes later ([RFC 9001 §5.4.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.2)). For Retry, where the integrity tag starts.
    #[inline]
    pub fn packet_number_offset(&self) -> usize {
        self.protected_at
    }

    /// A Retry packet's integrity tag, or `None` for other types.
    #[inline]
    pub fn integrity_tag(&self) -> Option<&'a [u8; RETRY_INTEGRITY_TAG_SIZE]> {
        if self.packet_type != LongPacketType::Retry {
            return None;
        }
        self.header.packet()[self.protected_at..].first_chunk()
    }

    /// The packet's bytes, from the first octet to the end of its payload, or of its integrity tag for Retry.
    #[inline]
    pub fn packet(&self) -> &'a [u8] {
        &self.header.packet()[..self.size]
    }

    /// The bytes after the packet, which may hold further coalesced packets ([RFC 9000 §12.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2)); always empty after a Retry packet, which extends to the end of its datagram.
    #[inline]
    pub fn rest(&self) -> &'a [u8] {
        &self.header.packet()[self.size..]
    }
}

/// The fields of a version 1 or 2 Initial, 0-RTT or Handshake packet's long header, for a sender to write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongHeaderFields<'a> {
    /// The version, 1 or 2.
    pub version: Version,
    /// The packet's type, which is not Retry.
    pub packet_type: LongPacketType,
    /// The destination connection identifier.
    pub destination: &'a [u8],
    /// The source connection identifier.
    pub source: &'a [u8],
    /// An Initial packet's token, which other types must leave empty.
    pub token: &'a [u8],
    /// The size of the packet number the sender writes after the header, 1 to 4 bytes.
    pub packet_number_size: usize,
    /// Whether to set the fixed bit, which a sender may clear only if the peer advertised `grease_quic_bit` ([RFC 9287](https://www.rfc-editor.org/rfc/rfc9287.html)).
    pub fixed_bit: bool,
}

impl LongHeaderFields<'_> {
    /// Writes the long header at the start of `output`, with its Length field left for [`LongHeaderLayout::set_length`] to fill once the payload is sealed, or returns `None`, writing nothing, if `output` is too short or a field is invalid: a version other than 1 or 2, the Retry type, an identifier longer than [`ConnectionId::SIZE_LIMIT`], a token for another type than Initial, a token larger than any datagram, or a packet number size other than 1 to 4.
    ///
    /// The reserved bits are zero, as they must be before header protection masks them. The packet number is the caller's to write at [`LongHeaderLayout::packet_number_offset`].
    pub fn encode(&self, output: &mut [u8]) -> Option<LongHeaderLayout> {
        let type_bits = type_bits(self.version, self.packet_type)?;
        let initial = self.packet_type == LongPacketType::Initial;
        if self.destination.len() > ConnectionId::SIZE_LIMIT
            || self.source.len() > ConnectionId::SIZE_LIMIT
            || !(1..=4).contains(&self.packet_number_size)
            || (!initial && !self.token.is_empty())
            || self.token.len() > TOKEN_SIZE_LIMIT
        {
            return None;
        }
        let token_size = VarInt::from(self.token.len() as u16);
        let token_field_size = if initial {
            token_size.size() + self.token.len()
        } else {
            0
        };
        let length_at = 7 + self.destination.len() + self.source.len() + token_field_size;
        let packet_number_at = length_at + LENGTH_FIELD_SIZE;
        let output = output.get_mut(..packet_number_at)?;
        output[0] = 0x80
            | if self.fixed_bit { FIXED_BIT } else { 0 }
            | type_bits << 4
            | (self.packet_number_size - 1) as u8;
        output[1..5].copy_from_slice(&self.version.0.to_be_bytes());
        let mut at = 5;
        for identifier in [self.destination, self.source] {
            output[at] = identifier.len() as u8;
            output[at + 1..at + 1 + identifier.len()].copy_from_slice(identifier);
            at += 1 + identifier.len();
        }
        if initial {
            at += token_size
                .encode(&mut output[at..])
                .expect("the output holds the token's size, as measured above");
            output[at..at + self.token.len()].copy_from_slice(self.token);
        }
        let layout = LongHeaderLayout {
            length_at,
            packet_number_at,
            packet_number_size: self.packet_number_size,
        };
        // A well-formed placeholder of zero until the payload's size is known.
        output[length_at..].copy_from_slice(&length_field(0));
        Some(layout)
    }
}

/// The fields of a version 1 or 2 Retry packet before its Retry Token, for a server to write ([RFC 9000 §17.2.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5)).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetryFields<'a> {
    /// The version, 1 or 2: that of the client's Initial packet.
    pub version: Version,
    /// The destination connection identifier: the source identifier of the client's Initial packet.
    pub destination: &'a [u8],
    /// The source connection identifier, the server's choice, which must differ from the destination identifier of the client's Initial packet ([§17.2.5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.1)).
    pub source: &'a [u8],
    /// The four low bits of the first octet, which carry nothing: a server sets them as it likes, and a client ignores them.
    pub unused_bits: u8,
}

impl RetryFields<'_> {
    /// Writes the Retry packet's header at the start of `output`, returning its size, where the Retry Token starts, or `None`, writing nothing, if `output` is too short or a field is invalid: a version other than 1 or 2, an identifier longer than [`ConnectionId::SIZE_LIMIT`], or unused bits beyond the four low ones. The fixed bit is set, since a server sends Retry before it knows whether the client advertised `grease_quic_bit`.
    ///
    /// The token and the [Retry Integrity Tag](RETRY_INTEGRITY_TAG_SIZE) follow it: the token is the server's, and must not be empty, and the tag is computed over the packet ([RFC 9001 §5.8](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.8)).
    #[inline]
    pub fn encode(&self, output: &mut [u8]) -> Option<usize> {
        let type_bits = match self.version {
            Version::V1 => 0b11,
            // Version 2's Retry type (RFC 9369 §3.2).
            Version::V2 => 0b00,
            _ => return None,
        };
        if self.destination.len() > ConnectionId::SIZE_LIMIT
            || self.source.len() > ConnectionId::SIZE_LIMIT
            || self.unused_bits > 0x0f
        {
            return None;
        }
        let size = 7 + self.destination.len() + self.source.len();
        let output = output.get_mut(..size)?;
        output[0] = 0x80 | FIXED_BIT | type_bits << 4 | self.unused_bits;
        output[1..5].copy_from_slice(&self.version.0.to_be_bytes());
        let mut at = 5;
        for identifier in [self.destination, self.source] {
            output[at] = identifier.len() as u8;
            output[at + 1..at + 1 + identifier.len()].copy_from_slice(identifier);
            at += 1 + identifier.len();
        }
        Some(size)
    }
}

/// The fields of a version 1 or 2 short header, for a sender to write ([RFC 9000 §17.3.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3.1)).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShortHeaderFields<'a> {
    /// The destination connection identifier.
    pub destination: &'a [u8],
    /// The latency spin bit ([RFC 9000 §17.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.4)).
    pub spin: bool,
    /// The key phase ([RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)).
    pub key_phase: bool,
    /// The size of the packet number the sender writes after the header, 1 to 4 bytes.
    pub packet_number_size: usize,
    /// Whether to set the fixed bit, which a sender may clear only if the peer advertised `grease_quic_bit`.
    pub fixed_bit: bool,
}

impl ShortHeaderFields<'_> {
    /// Writes the short header at the start of `output`, returning its size, where the packet number starts, or `None`, writing nothing, if `output` is too short, the identifier is longer than [`ConnectionId::SIZE_LIMIT`], or the packet number size is not 1 to 4. The reserved bits are zero.
    pub fn encode(&self, output: &mut [u8]) -> Option<usize> {
        if self.destination.len() > ConnectionId::SIZE_LIMIT
            || !(1..=4).contains(&self.packet_number_size)
        {
            return None;
        }
        let size = 1 + self.destination.len();
        let output = output.get_mut(..size)?;
        output[0] = if self.fixed_bit { FIXED_BIT } else { 0 }
            | u8::from(self.spin) << 5
            | u8::from(self.key_phase) << 2
            | (self.packet_number_size - 1) as u8;
        output[1..].copy_from_slice(self.destination);
        Some(size)
    }
}

/// The type bits of `packet_type` in `version`'s long headers, or `None` if `version` is not 1 or 2 or the type is Retry, which has no packet number.
fn type_bits(version: Version, packet_type: LongPacketType) -> Option<u8> {
    let bits = match packet_type {
        LongPacketType::Initial => 0,
        LongPacketType::ZeroRtt => 1,
        LongPacketType::Handshake => 2,
        LongPacketType::Retry => return None,
    };
    match version {
        Version::V1 => Some(bits),
        // Version 2 rotates the types by one: Initial is 0b01, and Retry 0b00 (RFC 9369 §3.2).
        Version::V2 => Some(bits + 1),
        _ => None,
    }
}

/// `value` as a size, if no more than `available`.
fn remaining_within(value: VarInt, available: usize) -> Result<usize, LongPacketError> {
    usize::try_from(value.value())
        .ok()
        .filter(|&size| size <= available)
        .ok_or(LongPacketError::Truncated)
}

/// Where a sender fills in the long header that [`LongHeaderFields::encode`] wrote.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongHeaderLayout {
    length_at: usize,
    packet_number_at: usize,
    packet_number_size: usize,
}

impl LongHeaderLayout {
    /// Where the packet number starts, in bytes from the first octet: the header's size.
    #[inline]
    pub fn packet_number_offset(&self) -> usize {
        self.packet_number_at
    }

    /// The packet number's size, in bytes, which the first octet states.
    #[inline]
    pub fn packet_number_size(&self) -> usize {
        self.packet_number_size
    }

    /// Writes into `header`, the bytes [`LongHeaderFields::encode`] wrote to, the Length field for `size` bytes of packet number, payload and AEAD tag, returning `None`, writing nothing, if `size` exceeds 16383 bytes, the two-byte field's limit, is less than 20 bytes, too few for header protection's sample, in which case the payload needs padding first, or `header` is shorter than the layout.
    pub fn set_length(&self, header: &mut [u8], size: usize) -> Option<()> {
        let field = header.get_mut(self.length_at..self.packet_number_at)?;
        let size = u16::try_from(size).ok().filter(|&size| {
            (LENGTH_LOWER_LIMIT..=u64::from(LENGTH_LIMIT)).contains(&u64::from(size))
        })?;
        field.copy_from_slice(&length_field(size));
        Some(())
    }
}

/// Why a long header's version-specific fields could not be read.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LongPacketError {
    /// The version is not 1 or 2.
    UnsupportedVersion,
    /// A connection identifier is longer than versions 1 and 2 allow.
    ConnectionIdTooLong,
    /// A variable-length field is cut off, or the token, the stated length or the integrity tag runs past the bytes parsed.
    Truncated,
    /// The Length field states fewer bytes than header protection's sample needs.
    TooShort,
    /// A Retry packet has no token.
    EmptyRetryToken,
}

impl fmt::Display for LongPacketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            LongPacketError::UnsupportedVersion => "not a version 1 or 2 packet",
            LongPacketError::ConnectionIdTooLong => "connection identifier longer than 20 bytes",
            LongPacketError::Truncated => "packet ends before its stated fields",
            LongPacketError::TooShort => "packet too short for header protection's sample",
            LongPacketError::EmptyRetryToken => "Retry packet without a token",
        })
    }
}

impl core::error::Error for LongPacketError {}

#[cfg(test)]
mod tests;
