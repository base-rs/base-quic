// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Version Negotiation packets, [RFC 8999 §6](https://www.rfc-editor.org/rfc/rfc8999.html#section-6) and [RFC 9000 §17.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.1).

use crate::{LongHeader, Version};
use core::fmt;

/// A received Version Negotiation packet: a long header of version 0 followed by the versions its sender supports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VersionNegotiation<'a> {
    header: LongHeader<'a>,
}

impl<'a> VersionNegotiation<'a> {
    /// Reads a Version Negotiation packet from its parsed header, which must be the datagram's only packet, since a Version Negotiation packet is never coalesced.
    ///
    /// # Errors
    ///
    /// [`VersionNegotiationError::OtherVersion`] if the header's version is not 0, [`VersionNegotiationError::NoVersions`] if no version follows it, and [`VersionNegotiationError::PartialVersion`] if the bytes after it are not a whole number of versions. RFC 8999 §6 requires the last two to be ignored.
    pub fn parse(header: LongHeader<'a>) -> Result<Self, VersionNegotiationError> {
        if header.version() != Version::NEGOTIATION {
            return Err(VersionNegotiationError::OtherVersion);
        }
        if header.remainder().is_empty() {
            return Err(VersionNegotiationError::NoVersions);
        }
        if !header.remainder().len().is_multiple_of(4) {
            return Err(VersionNegotiationError::PartialVersion);
        }
        Ok(Self { header })
    }

    /// The destination connection identifier, which a client compares with the source identifier it sent.
    pub fn destination(&self) -> &'a [u8] {
        self.header.destination()
    }

    /// The source connection identifier, which a client compares with the destination identifier it sent.
    pub fn source(&self) -> &'a [u8] {
        self.header.source()
    }

    /// The versions listed, in order, possibly including reserved versions. A client must discard a Version Negotiation packet that lists the version it chose ([RFC 9000 §6.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-6.2)).
    pub fn versions(&self) -> impl ExactSizeIterator<Item = Version> + 'a {
        self.header
            .remainder()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&bytes| Version(u32::from_be_bytes(bytes)))
    }

    /// The size of a Version Negotiation packet with identifiers of these sizes and `version_count` versions, in bytes.
    pub const fn size(destination_size: usize, source_size: usize, version_count: usize) -> usize {
        7 + destination_size + source_size + 4 * version_count
    }

    /// Writes a Version Negotiation packet at the start of `output`, returning its size, or `None`, writing nothing, if `output` is too short, an identifier is longer than 255 bytes, or `versions` is empty, since a packet without versions is ignored.
    ///
    /// The low seven bits of `unused` fill the first octet after the header form bit; RFC 9000 asks servers to set its most significant, `0x40`, where QUIC shares a port with other protocols, and the rest arbitrarily, so pass random bits with `0x40` set. Include a [reserved version](Version::reserved) in `versions` so that clients keep ignoring versions they do not know.
    pub fn encode(
        output: &mut [u8],
        destination: &[u8],
        source: &[u8],
        versions: &[Version],
        unused: u8,
    ) -> Option<usize> {
        let destination_size = u8::try_from(destination.len()).ok()?;
        let source_size = u8::try_from(source.len()).ok()?;
        if versions.is_empty() {
            return None;
        }
        let size = Self::size(destination.len(), source.len(), versions.len());
        let output = output.get_mut(..size)?;
        output[0] = 0x80 | unused;
        output[1..5].copy_from_slice(&Version::NEGOTIATION.0.to_be_bytes());
        output[5] = destination_size;
        let source_at = 6 + destination.len();
        output[6..source_at].copy_from_slice(destination);
        output[source_at] = source_size;
        let versions_at = source_at + 1 + source.len();
        output[source_at + 1..versions_at].copy_from_slice(source);
        for (bytes, version) in output[versions_at..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(versions)
        {
            bytes.copy_from_slice(&version.0.to_be_bytes());
        }
        Some(size)
    }

    /// Writes the Version Negotiation packet that answers `received`, at the start of `output`: its destination identifier is the received source identifier and its source identifier the received destination identifier, as [RFC 8999 §6](https://www.rfc-editor.org/rfc/rfc8999.html#section-6) and [RFC 9000 §17.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.1) require. Returns its size, or `None`, writing nothing, if `output` is too short or `versions` is empty.
    pub fn encode_answer(
        output: &mut [u8],
        received: &LongHeader<'_>,
        versions: &[Version],
        unused: u8,
    ) -> Option<usize> {
        Self::encode(
            output,
            received.source(),
            received.destination(),
            versions,
            unused,
        )
    }
}

/// Why a packet is not a valid Version Negotiation packet.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum VersionNegotiationError {
    /// The header's version is not 0.
    OtherVersion,
    /// No version follows the header.
    NoVersions,
    /// The version list ends partway through a version.
    PartialVersion,
}

impl fmt::Display for VersionNegotiationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            VersionNegotiationError::OtherVersion => "not a Version Negotiation packet",
            VersionNegotiationError::NoVersions => "Version Negotiation lists no versions",
            VersionNegotiationError::PartialVersion => {
                "Version Negotiation list ends within a version"
            }
        })
    }
}

impl core::error::Error for VersionNegotiationError {}

#[cfg(test)]
mod tests;
