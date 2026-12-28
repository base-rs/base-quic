// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The reassembly of one level's CRYPTO stream ([RFC 9000 §7.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.5)): data that arrives in order goes to the session without a copy, and data that arrives ahead of it waits in a window until the gap before it fills.

use crate::TransportErrorCode;

#[cfg(test)]
mod tests;

/// How far past the next byte the session expects that a CRYPTO frame arriving ahead of it may reach, in bytes; a frame reaching further closes the connection with `CRYPTO_BUFFER_EXCEEDED`. RFC 9000 §7.5 requires at least 4096 bytes. A frame that starts at or before that byte waits for nothing, so its size is not bounded.
pub const CRYPTO_BUFFER_SIZE_LIMIT: usize = 16 * 1024;

const WORD_BITS: usize = u64::BITS as usize;

/// One level's CRYPTO stream.
#[derive(Debug, Default)]
pub(super) struct Reassembly {
    /// The offset of the next byte the session expects.
    delivered: u64,
    /// The end of the data that waits, which waits only while it is past `delivered`.
    buffered_end: u64,
    /// The data that waits, in a ring of [`CRYPTO_BUFFER_SIZE_LIMIT`] bytes in which the byte at offset `o` is at `o % CRYPTO_BUFFER_SIZE_LIMIT`. It is empty while nothing waits.
    buffer: Vec<u8>,
    /// Which bytes of the ring hold data, a bit for each.
    present: Vec<u64>,
}

impl Reassembly {
    /// Takes the data of a CRYPTO frame at `offset`, passing to `deliver`, in order and once each, the bytes that follow those already delivered.
    ///
    /// # Errors
    ///
    /// `CRYPTO_BUFFER_EXCEEDED` if the frame starts after the next byte expected and ends more than [`CRYPTO_BUFFER_SIZE_LIMIT`] bytes past it, or the error `deliver` returns.
    pub(super) fn receive(
        &mut self,
        offset: u64,
        data: &[u8],
        mut deliver: impl FnMut(&[u8]) -> Result<(), TransportErrorCode>,
    ) -> Result<(), TransportErrorCode> {
        let end = offset.saturating_add(data.len() as u64);
        if end <= self.delivered || data.is_empty() {
            return Ok(());
        }
        if offset <= self.delivered {
            let start = self.delivered;
            deliver(&data[(start - offset) as usize..])?;
            self.delivered = end;
            if self.buffered_end > start {
                // The frame filled the gap: what waited under it is delivered already, and what follows it may now be.
                self.release(start, end);
                self.drain(&mut deliver)?;
            }
        } else {
            if end - self.delivered > CRYPTO_BUFFER_SIZE_LIMIT as u64 {
                return Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED);
            }
            if self.buffer.is_empty() {
                self.buffer = vec![0; CRYPTO_BUFFER_SIZE_LIMIT];
                self.present = vec![0; CRYPTO_BUFFER_SIZE_LIMIT / WORD_BITS];
            }
            let (first, second) = split(offset, data.len());
            self.buffer[first.0..first.0 + first.1].copy_from_slice(&data[..first.1]);
            self.buffer[..second].copy_from_slice(&data[first.1..]);
            update(&mut self.present, first.0, first.1, true);
            update(&mut self.present, 0, second, true);
            self.buffered_end = self.buffered_end.max(end);
        }
        Ok(())
    }

    /// Delivers the data that waits from `delivered` on, as far as it runs without a gap, and frees the window once nothing waits.
    fn drain(
        &mut self,
        deliver: &mut impl FnMut(&[u8]) -> Result<(), TransportErrorCode>,
    ) -> Result<(), TransportErrorCode> {
        loop {
            let at = ring(self.delivered);
            let size = run(&self.present, at);
            if size == 0 {
                break;
            }
            deliver(&self.buffer[at..at + size])?;
            update(&mut self.present, at, size, false);
            self.delivered += size as u64;
        }
        if self.buffered_end <= self.delivered {
            self.buffer = Vec::new();
            self.present = Vec::new();
        }
        Ok(())
    }

    /// The offset of the next byte the session expects: the end of the data received, unless some [`is_waiting`](Self::is_waiting).
    #[inline]
    pub(super) fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Whether data has arrived ahead of a gap and waits for it.
    #[inline]
    pub(super) fn is_waiting(&self) -> bool {
        self.buffered_end > self.delivered
    }

    /// Clears the bits of the bytes from `start` to `end`, which a frame delivered without the window, as far as the window reaches: bytes past it were never set.
    fn release(&mut self, start: u64, end: u64) {
        let (first, second) = split(
            start,
            ((end - start) as usize).min(CRYPTO_BUFFER_SIZE_LIMIT),
        );
        update(&mut self.present, first.0, first.1, false);
        update(&mut self.present, 0, second, false);
    }
}

/// Where the byte at `offset` is in the ring.
#[inline]
fn ring(offset: u64) -> usize {
    (offset % CRYPTO_BUFFER_SIZE_LIMIT as u64) as usize
}

/// The ring positions of `size` bytes from `offset`, at most the ring's size: the position and size of the part before the ring's end, and the size of the part from its start.
#[inline]
fn split(offset: u64, size: usize) -> ((usize, usize), usize) {
    let at = ring(offset);
    let first = size.min(CRYPTO_BUFFER_SIZE_LIMIT - at);
    ((at, first), size - first)
}

/// Sets, or clears, the `size` bits from `start`, which end at or before the ring's end.
fn update(bits: &mut [u64], start: usize, size: usize, set: bool) {
    let end = start + size;
    let mut position = start;
    while position < end {
        let bit = position % WORD_BITS;
        let count = (WORD_BITS - bit).min(end - position);
        let mask = (u64::MAX >> (WORD_BITS - count)) << bit;
        let word = &mut bits[position / WORD_BITS];
        if set {
            *word |= mask;
        } else {
            *word &= !mask;
        }
        position += count;
    }
}

/// The count of bits set from `start` on, up to the first one clear or the ring's end.
fn run(bits: &[u64], start: usize) -> usize {
    let mut position = start;
    while position < CRYPTO_BUFFER_SIZE_LIMIT {
        let bit = position % WORD_BITS;
        let ones = (bits[position / WORD_BITS] >> bit).trailing_ones() as usize;
        if ones < WORD_BITS - bit {
            return position + ones - start;
        }
        position += WORD_BITS - bit;
    }
    position - start
}
