// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Variable-length integers, [RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000.html#section-16).

use core::fmt;

/// An integer of at most 62 bits, encoded in 1, 2, 4 or 8 bytes, the two most significant bits of the first byte giving the size.
///
/// Every encoding of a value is accepted when decoding, including ones longer than necessary; where a field requires the shortest encoding, as a frame type does, compare [`size`](Self::size) with the size decoded.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VarInt(u64);

impl VarInt {
    /// The largest value, 2⁶² − 1.
    pub const MAX: VarInt = VarInt((1 << 62) - 1);

    /// The largest encoded size, in bytes.
    pub const SIZE_LIMIT: usize = 8;

    /// Returns `value` if it is at most [`MAX`](Self::MAX).
    pub const fn new(value: u64) -> Option<Self> {
        if value <= Self::MAX.0 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// A value that always fits.
    pub const fn from_u32(value: u32) -> Self {
        Self(value as u64)
    }

    /// The value.
    pub const fn value(self) -> u64 {
        self.0
    }

    /// The size of the shortest encoding, in bytes.
    pub const fn size(self) -> usize {
        if self.0 < 1 << 6 {
            1
        } else if self.0 < 1 << 14 {
            2
        } else if self.0 < 1 << 30 {
            4
        } else {
            8
        }
    }

    /// The size of the encoding that starts with `first`, in bytes.
    pub const fn encoded_size(first: u8) -> usize {
        1 << (first >> 6)
    }

    /// Decodes the integer at the start of `input`, returning it and the bytes its encoding used, or `None` if `input` ends first.
    #[inline]
    pub fn decode(input: &[u8]) -> Option<(Self, usize)> {
        let &first = input.first()?;
        let size = Self::encoded_size(first);
        let bytes = input.get(..size)?;
        let high = first & 0x3f;
        let value = match size {
            1 => u64::from(high),
            2 => u64::from(u16::from_be_bytes([high, bytes[1]])),
            4 => u64::from(u32::from_be_bytes([high, bytes[1], bytes[2], bytes[3]])),
            // The only other size two bits give.
            _ => u64::from_be_bytes([
                high, bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
        };
        Some((Self(value), size))
    }

    /// Writes the shortest encoding at the start of `output`, returning its size, or `None`, writing nothing, if `output` is too short.
    #[inline]
    pub fn encode(self, output: &mut [u8]) -> Option<usize> {
        self.encode_with_size(self.size(), output)
    }

    /// Writes an encoding of `size` bytes at the start of `output`, returning `size`, or `None`, writing nothing, if `size` is not 1, 2, 4 or 8, is shorter than the value needs, or is longer than `output`.
    ///
    /// A field written before what it describes is known, such as a long header's length, takes a fixed size this way.
    #[inline]
    pub fn encode_with_size(self, size: usize, output: &mut [u8]) -> Option<usize> {
        if size < self.size() {
            return None;
        }
        let output = output.get_mut(..size)?;
        match size {
            1 => output[0] = self.0 as u8,
            2 => output.copy_from_slice(&(self.0 as u16 | 0x4000).to_be_bytes()),
            4 => output.copy_from_slice(&(self.0 as u32 | 0x8000_0000).to_be_bytes()),
            8 => output.copy_from_slice(&(self.0 | 0xc000_0000_0000_0000).to_be_bytes()),
            _ => return None,
        }
        Some(size)
    }
}

impl From<u8> for VarInt {
    fn from(value: u8) -> Self {
        Self(u64::from(value))
    }
}

impl From<u16> for VarInt {
    fn from(value: u16) -> Self {
        Self(u64::from(value))
    }
}

impl From<u32> for VarInt {
    fn from(value: u32) -> Self {
        Self::from_u32(value)
    }
}

impl TryFrom<u64> for VarInt {
    type Error = VarIntRangeError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(VarIntRangeError)
    }
}

impl TryFrom<usize> for VarInt {
    type Error = VarIntRangeError;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        // No Rust target has a `usize` wider than 64 bits.
        Self::try_from(value as u64)
    }
}

impl From<VarInt> for u64 {
    fn from(value: VarInt) -> Self {
        value.0
    }
}

impl fmt::Display for VarInt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// A value too large for a [`VarInt`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VarIntRangeError;

impl fmt::Display for VarIntRangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("value exceeds 2^62 - 1")
    }
}

impl core::error::Error for VarIntRangeError {}

#[cfg(test)]
mod tests;
