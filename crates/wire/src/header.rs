// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The version-independent packet headers of [RFC 8999 §5](https://www.rfc-editor.org/rfc/rfc8999.html#section-5).
//!
//! Only the fields every QUIC version keeps are read: the header form, and for long headers the version and both connection identifiers, for short headers the destination identifier. Nothing here removes packet or header protection.

use crate::Version;
use core::fmt;

/// The smallest UDP payload that may carry a QUIC version 1 or 2 Initial packet from a client, in bytes ([RFC 9000 §14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1)); smaller datagrams are not answered with Version Negotiation.
pub const MINIMUM_INITIAL_DATAGRAM_SIZE: usize = 1200;

/// The header form bit of the first octet: set for long headers.
const LONG_FORM: u8 = 0x80;

/// The header of the first packet of a datagram, or of any packet, read without keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Header<'a> {
    /// A long header, with a version and both connection identifiers.
    Long(LongHeader<'a>),
    /// A short header, with only a destination identifier, whose size the receiver must know.
    Short(ShortHeader<'a>),
}

impl<'a> Header<'a> {
    /// Parses the header at the start of `packet`.
    ///
    /// A short header does not state the size of its destination identifier. `short_destination_size` is given the bytes after the first octet and returns that size, or `None` if it is not known: a router or server reads the codepoint in the identifier's first octet, and a client returns the fixed size of the identifiers it issues. The bytes may be empty. It is not called for long headers.
    ///
    /// # Errors
    ///
    /// [`HeaderError::Truncated`] if `packet` ends before the fields it needs, and [`HeaderError::UnknownDestinationSize`] if `short_destination_size` returns `None`.
    #[inline]
    pub fn parse(
        packet: &'a [u8],
        short_destination_size: impl FnOnce(&[u8]) -> Option<usize>,
    ) -> Result<Self, HeaderError> {
        let (&first, rest) = packet.split_first().ok_or(HeaderError::Truncated)?;
        if first & LONG_FORM == 0 {
            let destination_size =
                short_destination_size(rest).ok_or(HeaderError::UnknownDestinationSize)?;
            if destination_size > rest.len() {
                return Err(HeaderError::Truncated);
            }
            return Ok(Header::Short(ShortHeader {
                packet,
                destination_size,
            }));
        }
        let &[v0, v1, v2, v3, destination_size, ..] = rest else {
            return Err(HeaderError::Truncated);
        };
        let source_size_at = 6 + usize::from(destination_size);
        let &source_size = packet.get(source_size_at).ok_or(HeaderError::Truncated)?;
        if source_size_at + 1 + usize::from(source_size) > packet.len() {
            return Err(HeaderError::Truncated);
        }
        Ok(Header::Long(LongHeader {
            packet,
            version: Version(u32::from_be_bytes([v0, v1, v2, v3])),
            destination_size,
            source_size,
        }))
    }

    /// The first octet, whose bits after the header form are the version's.
    #[inline]
    pub fn first_octet(&self) -> u8 {
        match self {
            Header::Long(header) => header.first_octet(),
            Header::Short(header) => header.first_octet(),
        }
    }

    /// The destination connection identifier, which every packet of a datagram shares and a router routes by.
    #[inline]
    pub fn destination(&self) -> &'a [u8] {
        match self {
            Header::Long(header) => header.destination(),
            Header::Short(header) => header.destination(),
        }
    }
}

impl<'a> Header<'a> {
    /// The bytes from the destination identifier to the end of those parsed.
    #[inline]
    pub(crate) fn destination_onward(&self) -> &'a [u8] {
        match self {
            Header::Long(header) => &header.packet[6..],
            Header::Short(header) => &header.packet[1..],
        }
    }
}

/// A long header's version-independent fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongHeader<'a> {
    packet: &'a [u8],
    version: Version,
    destination_size: u8,
    source_size: u8,
}

impl<'a> LongHeader<'a> {
    /// The first octet.
    #[inline]
    pub fn first_octet(&self) -> u8 {
        self.packet[0]
    }

    /// The version.
    #[inline]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The destination connection identifier, of up to 255 bytes; QUIC versions 1 and 2 allow at most 20.
    #[inline]
    pub fn destination(&self) -> &'a [u8] {
        &self.packet[6..6 + usize::from(self.destination_size)]
    }

    /// The source connection identifier, of up to 255 bytes; QUIC versions 1 and 2 allow at most 20.
    #[inline]
    pub fn source(&self) -> &'a [u8] {
        let start = 7 + usize::from(self.destination_size);
        &self.packet[start..start + usize::from(self.source_size)]
    }

    /// The size of the version-independent fields, in bytes, where [`remainder`](Self::remainder) starts.
    #[inline]
    pub fn header_size(&self) -> usize {
        7 + usize::from(self.destination_size) + usize::from(self.source_size)
    }

    /// The bytes after the version-independent fields, to the end of the bytes parsed, which may hold further coalesced packets.
    #[inline]
    pub fn remainder(&self) -> &'a [u8] {
        &self.packet[self.header_size()..]
    }

    /// The bytes parsed, from the first octet.
    #[inline]
    pub fn packet(&self) -> &'a [u8] {
        self.packet
    }

    /// The packet's type, for QUIC versions 1 and 2, whose long headers carry it unprotected, or `None` for other versions.
    ///
    /// It does not check that the header is valid for those versions: an endpoint must still discard a packet whose identifiers are longer than 20 bytes, or whose fixed bit, `0x40` of the first octet, is clear unless it advertised `grease_quic_bit` ([RFC 9000 §17.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2), [RFC 9287](https://www.rfc-editor.org/rfc/rfc9287.html)).
    #[inline]
    pub fn packet_type(&self) -> Option<LongPacketType> {
        let bits = self.first_octet() >> 4 & 0b11;
        let types = match self.version {
            Version::V1 => [
                LongPacketType::Initial,
                LongPacketType::ZeroRtt,
                LongPacketType::Handshake,
                LongPacketType::Retry,
            ],
            Version::V2 => [
                LongPacketType::Retry,
                LongPacketType::Initial,
                LongPacketType::ZeroRtt,
                LongPacketType::Handshake,
            ],
            _ => return None,
        };
        Some(types[usize::from(bits)])
    }

    /// Whether an endpoint supporting the versions `supported` accepts should answer this packet with Version Negotiation: its version is neither 0 nor supported, and, parsed from the start of its datagram, the datagram is at least [`MINIMUM_INITIAL_DATAGRAM_SIZE`] ([RFC 9000 §5.2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-5.2.2), [§6.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-6.1)). A packet of version 0 is itself Version Negotiation and is never answered ([RFC 8999 §6](https://www.rfc-editor.org/rfc/rfc8999.html#section-6)).
    ///
    /// This assumes every supported version can start a connection in [`MINIMUM_INITIAL_DATAGRAM_SIZE`], as versions 1 and 2 can. Rate limiting the answers is the caller's.
    #[inline]
    pub fn needs_version_negotiation(&self, supported: impl FnOnce(Version) -> bool) -> bool {
        self.version != Version::NEGOTIATION
            && self.packet.len() >= MINIMUM_INITIAL_DATAGRAM_SIZE
            && !supported(self.version)
    }
}

/// The types of QUIC version 1 and 2 long-header packets.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LongPacketType {
    /// An Initial packet.
    Initial,
    /// A 0-RTT packet.
    ZeroRtt,
    /// A Handshake packet.
    Handshake,
    /// A Retry packet.
    Retry,
}

/// A short header's version-independent fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShortHeader<'a> {
    packet: &'a [u8],
    destination_size: usize,
}

impl<'a> ShortHeader<'a> {
    /// The first octet.
    #[inline]
    pub fn first_octet(&self) -> u8 {
        self.packet[0]
    }

    /// The destination connection identifier.
    #[inline]
    pub fn destination(&self) -> &'a [u8] {
        &self.packet[1..self.header_size()]
    }

    /// The size of the version-independent fields, in bytes, where [`remainder`](Self::remainder) starts.
    #[inline]
    pub fn header_size(&self) -> usize {
        1 + self.destination_size
    }

    /// The latency spin bit of a QUIC version 1 or 2 short header, which header protection leaves readable ([RFC 9000 §17.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.4)).
    #[inline]
    pub fn spin_bit(&self) -> bool {
        self.first_octet() & 0x20 != 0
    }

    /// The bytes after the destination identifier, to the end of the bytes parsed.
    #[inline]
    pub fn remainder(&self) -> &'a [u8] {
        &self.packet[self.header_size()..]
    }

    /// The bytes parsed, from the first octet.
    #[inline]
    pub fn packet(&self) -> &'a [u8] {
        self.packet
    }
}

/// Why a header could not be parsed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum HeaderError {
    /// The bytes end before the fields the header needs.
    Truncated,
    /// The receiver does not know the size of a short header's destination identifier.
    UnknownDestinationSize,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            HeaderError::Truncated => "packet ends within its header",
            HeaderError::UnknownDestinationSize => "unknown destination connection identifier size",
        })
    }
}

impl core::error::Error for HeaderError {}

#[cfg(test)]
mod tests;
