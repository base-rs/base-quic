// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Packet numbers, sent truncated to the bytes a receiver needs to recover them ([RFC 9000 §17.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.1), [Appendix A](https://www.rfc-editor.org/rfc/rfc9000.html#appendix-A)).

use core::fmt;

/// A packet number: an integer from 0 to 2^62 − 1, never reused within a packet number space.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PacketNumber(u64);

impl PacketNumber {
    /// The largest packet number.
    pub const MAX: PacketNumber = PacketNumber((1 << 62) - 1);

    /// The packet number `value`, or `None` if it exceeds [`MAX`](Self::MAX).
    #[inline]
    pub const fn new(value: u64) -> Option<Self> {
        if value > Self::MAX.0 {
            None
        } else {
            Some(Self(value))
        }
    }

    /// The packet number's value.
    #[inline]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// The fewest bytes, from 1 to 4, that let a receiver recover this packet number when the peer has acknowledged packets up to `largest_acknowledged`, or none in this space.
    ///
    /// The truncated number must span more than twice the packet numbers not yet acknowledged, so that it decodes correctly whichever of them the receiver last saw ([RFC 9000 §17.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.1)). Four bytes cover fewer than 2^31 packets in flight; a sender with more in flight cannot be decoded reliably, and is given four.
    pub fn encoded_size(self, largest_acknowledged: Option<PacketNumber>) -> usize {
        let unacknowledged = match largest_acknowledged {
            Some(largest) => self.0.saturating_sub(largest.0),
            None => self.0 + 1,
        };
        // The smallest size whose half-window exceeds the unacknowledged range.
        (1..4)
            .find(|&size| unacknowledged < 1 << (8 * size - 1))
            .unwrap_or(4)
    }

    /// Writes the packet number's `size` least significant bytes, most significant first, at the start of `output`, returning `size`, or `None`, writing nothing, if `size` is not 1 to 4 or `output` is shorter.
    pub fn encode(self, size: usize, output: &mut [u8]) -> Option<usize> {
        if !(1..=4).contains(&size) {
            return None;
        }
        output
            .get_mut(..size)?
            .copy_from_slice(&self.0.to_be_bytes()[8 - size..]);
        Some(size)
    }

    /// Recovers the packet number whose `size` least significant bytes, from 1 to 4, are `truncated`, as the one closest to the packet after `largest_received`, the largest packet number received in this space, or the first if none has been ([RFC 9000 Appendix A.3](https://www.rfc-editor.org/rfc/rfc9000.html#appendix-A.3)).
    ///
    /// # Errors
    ///
    /// [`PacketNumberError`] if `size` is not 1 to 4, `truncated` does not fit in it, or the packet number recovered would exceed [`MAX`](Self::MAX), which happens only when `largest_received` is within a window of it, since no packet can follow the last.
    pub fn decode(
        truncated: u32,
        size: usize,
        largest_received: Option<PacketNumber>,
    ) -> Result<Self, PacketNumberError> {
        if !(1..=4).contains(&size) || u64::from(truncated) >> (8 * size) != 0 {
            return Err(PacketNumberError);
        }
        let expected = largest_received.map_or(0, |largest| largest.0 + 1);
        let window = 1u64 << (8 * size);
        let half_window = window / 2;
        let candidate = (expected & !(window - 1)) | u64::from(truncated);
        // The candidate is in the window around `expected`, or one window either side of it; the arithmetic is the RFC's, with its signed comparisons rewritten for unsigned values.
        let value = if candidate + half_window <= expected && candidate < (1 << 62) - window {
            candidate + window
        } else if candidate > expected + half_window && candidate >= window {
            candidate - window
        } else {
            candidate
        };
        Self::new(value).ok_or(PacketNumberError)
    }
}

/// A truncated packet number whose size is not 1 to 4 bytes, that does not fit in its size, or that would decode beyond [`PacketNumber::MAX`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PacketNumberError;

impl fmt::Display for PacketNumberError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("truncated packet number is malformed or beyond the largest")
    }
}

impl core::error::Error for PacketNumberError {}

#[cfg(test)]
mod tests;
