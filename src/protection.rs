// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Packet and header protection ([RFC 9001 §5](https://www.rfc-editor.org/rfc/rfc9001.html#section-5)), in place, with the keys of a [`tls`] provider.
//!
//! A sender assembles a packet in its datagram: the header, room for the packet number, the frames, and [`TAG_SIZE`] bytes for the tag. A long header's Length field is filled first, since the header is the AEAD's associated data. [`seal`] then writes the packet number, encrypts the payload, and masks the header.
//!
//! A receiver bounds each packet in its datagram, as [`LongPacket`](crate::wire::LongPacket) does for long headers, and calls [`remove_header_protection`], which gives the first octet, the packet number and the header's size. With them it chooses the packet key, by the key phase of a short header, and calls [`open`], which authenticates and decrypts the payload in place.
//!
//! The first octet's reserved bits are only meaningful once a packet authenticates: a receiver checks them after [`open`] succeeds ([RFC 9000 §17.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2)). So that timing reveals nothing about the packet number, a receiver also rejects a duplicate packet number only after opening the packet ([RFC 9001 §9.5](https://www.rfc-editor.org/rfc/rfc9001.html#section-9.5)), and these functions mask, unmask and write a packet number in the same time whatever its size or value; recovering its full value then compares it with the largest received.
//!
//! The Initial keys come from the provider's `initial_keys`, for the version that [`tls_version`] maps.

use crate::tls::{self, CryptoError, DirectionalKeys, HeaderKey, PacketKey, SAMPLE_SIZE};
use crate::wire::{PacketNumber, Version};

#[cfg(test)]
mod tests;

pub use crate::tls::TAG_SIZE;

/// How far after the packet number's start the header protection sample begins: as though the packet number were four bytes ([RFC 9001 §5.4.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.2)).
const SAMPLE_OFFSET: usize = 4;

/// The least size of a packet from its packet number on, in bytes: the four bytes before the sample, and the sample.
pub const PROTECTED_SIZE_LOWER_LIMIT: usize = SAMPLE_OFFSET + SAMPLE_SIZE;

/// The provider's version for a QUIC `version`, or `None` for a version other than 1 or 2, whose keys no provider derives.
pub fn tls_version(version: Version) -> Option<tls::Version> {
    match version {
        Version::V1 => Some(tls::Version::V1),
        Version::V2 => Some(tls::Version::V2),
        _ => None,
    }
}

/// A packet's header, its protection removed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct UnprotectedHeader {
    first_octet: u8,
    packet_number: PacketNumber,
    size: usize,
}

impl UnprotectedHeader {
    /// The first octet: of a short header, its key phase and reserved bits; of a long header, its reserved bits.
    #[inline]
    pub fn first_octet(&self) -> u8 {
        self.first_octet
    }

    /// The packet number, recovered from its truncated form.
    #[inline]
    pub fn packet_number(&self) -> PacketNumber {
        self.packet_number
    }

    /// The header's size, in bytes, up to and including the packet number: where the payload starts.
    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }
}

/// Protects the packet at the start of `packet`, whose packet number, of the size its first octet states, starts at `packet_number_offset`: writes the low bytes of `packet_number` there, as many as that size, which the sender chose with [`PacketNumber::encoded_size`], seals the payload after it in place, whose last [`TAG_SIZE`] bytes receive the tag, and masks the header.
///
/// # Errors
///
/// [`CryptoError`], changing nothing, if `packet` has fewer than [`PROTECTED_SIZE_LOWER_LIMIT`] bytes from the packet number on, so that the payload needs padding, or `packet_number_offset` is 0, where the first octet is. [`CryptoError`] also if the key refuses the payload, as one over its limit; the packet is then unspecified.
pub fn seal<P: PacketKey, H: HeaderKey>(
    keys: &DirectionalKeys<P, H>,
    packet_number: PacketNumber,
    packet_number_offset: usize,
    packet: &mut [u8],
) -> Result<(), CryptoError> {
    let sample_at = sample_offset(packet_number_offset, packet.len())?;
    let size = packet_number_size(packet[0]);
    let header_size = packet_number_offset + size;
    write_packet_number(packet, packet_number_offset, size, packet_number);
    let (header, payload) = packet.split_at_mut(header_size);
    keys.packet
        .seal_in_place(packet_number.value(), header, payload)?;
    let mask = keys.header.mask(sample(packet, sample_at));
    packet[0] ^= mask[0] & first_octet_bits(packet[0]);
    mask_packet_number(packet, packet_number_offset, size, &mask);
    Ok(())
}

/// Removes header protection from the packet that `packet` holds, from its first octet to the end of its payload, whose packet number starts at `packet_number_offset`, and recovers the packet number as the one nearest after `largest_received`, the largest received in its space.
///
/// # Errors
///
/// [`CryptoError`] if `packet` has fewer than [`PROTECTED_SIZE_LOWER_LIMIT`] bytes from the packet number on, which a receiver drops it for ([RFC 9001 §5.4.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.2)), or `packet_number_offset` is 0, where the first octet is, changing nothing in either case, or if the packet number recovered would exceed [`PacketNumber::MAX`]. The header is then unspecified.
pub fn remove_header_protection<H: HeaderKey>(
    key: &H,
    largest_received: Option<PacketNumber>,
    packet_number_offset: usize,
    packet: &mut [u8],
) -> Result<UnprotectedHeader, CryptoError> {
    let sample_at = sample_offset(packet_number_offset, packet.len())?;
    let mask = key.mask(sample(packet, sample_at));
    packet[0] ^= mask[0] & first_octet_bits(packet[0]);
    let size = packet_number_size(packet[0]);
    let truncated = mask_packet_number(packet, packet_number_offset, size, &mask);
    let packet_number =
        PacketNumber::decode(truncated, size, largest_received).map_err(|_| CryptoError)?;
    Ok(UnprotectedHeader {
        first_octet: packet[0],
        packet_number,
        size: packet_number_offset + size,
    })
}

/// Authenticates and decrypts in place the payload of the packet that `packet` holds, whose header protection [`remove_header_protection`] removed, returning the plaintext: the payload without its tag.
///
/// # Errors
///
/// [`CryptoError`] if the packet does not authenticate, which a receiver drops it for, or if `packet` is shorter than `header` and a tag. The payload is then unspecified, so a receiver that checks for a stateless reset copies the packet's last 16 bytes first.
pub fn open<'a, P: PacketKey>(
    key: &P,
    header: UnprotectedHeader,
    packet: &'a mut [u8],
) -> Result<&'a mut [u8], CryptoError> {
    let (aad, payload) = packet
        .split_at_mut_checked(header.size)
        .ok_or(CryptoError)?;
    key.open_in_place(header.packet_number.value(), aad, payload)
}

/// Where the sample starts in a packet of `size` bytes whose packet number starts at `packet_number_offset`, if the sample fits and the packet number follows the first octet.
#[inline]
fn sample_offset(packet_number_offset: usize, size: usize) -> Result<usize, CryptoError> {
    match packet_number_offset.checked_add(PROTECTED_SIZE_LOWER_LIMIT) {
        Some(end) if packet_number_offset != 0 && end <= size => {
            Ok(packet_number_offset + SAMPLE_OFFSET)
        }
        _ => Err(CryptoError),
    }
}

/// The sample at `at`, which [`sample_offset`] checked.
#[inline]
fn sample(packet: &[u8], at: usize) -> &[u8; SAMPLE_SIZE] {
    packet[at..at + SAMPLE_SIZE]
        .try_into()
        .expect("the range is the sample's size")
}

/// The size of the packet number, 1 to 4 bytes, that an unprotected first octet states.
#[inline]
fn packet_number_size(first_octet: u8) -> usize {
    usize::from(first_octet & 0x03) + 1
}

/// The bits of the first octet that header protection masks: the four lowest of a long header, the five lowest of a short one ([RFC 9001 §5.4.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.1)).
#[inline]
fn first_octet_bits(first_octet: u8) -> u8 {
    if first_octet & 0x80 != 0 { 0x0f } else { 0x1f }
}

/// Writes the low `size` bytes of `packet_number` at `at` as a four-byte word, keeping the bytes after them, so that its time does not depend on `size`, as a copy of `size` bytes would; the sample's position guarantees that four bytes follow `at`.
#[inline]
fn write_packet_number(packet: &mut [u8], at: usize, size: usize, packet_number: PacketNumber) {
    let bytes: &mut [u8; 4] = (&mut packet[at..at + 4])
        .try_into()
        .expect("the range is four bytes");
    let shift = 32 - 8 * size;
    let kept = u32::from_be_bytes(*bytes) & !(u32::MAX << shift);
    *bytes = (kept | (packet_number.value() as u32) << shift).to_be_bytes();
}

/// Applies `mask` to the `size`-byte packet number at `at`, returning its value after masking. It masks four bytes, leaving those after the packet number as they were, so that its time does not depend on `size`; the sample's position guarantees that four bytes follow `at`.
#[inline]
fn mask_packet_number(packet: &mut [u8], at: usize, size: usize, mask: &[u8; 5]) -> u32 {
    let bytes: &mut [u8; 4] = (&mut packet[at..at + 4])
        .try_into()
        .expect("the range is four bytes");
    let mask =
        u32::from_be_bytes([mask[1], mask[2], mask[3], mask[4]]) & (u32::MAX << (32 - 8 * size));
    let word = u32::from_be_bytes(*bytes) ^ mask;
    *bytes = word.to_be_bytes();
    word >> (32 - 8 * size)
}
