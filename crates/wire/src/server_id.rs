// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Server identifiers, which routable connection identifiers carry ([QUIC-LB §5.1](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.1)).

use core::fmt;

/// A server identifier of 1 to [`SIZE_LIMIT`](Self::SIZE_LIMIT) bytes, held inline.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ServerId {
    // Bytes past `size` are zero, so the derived comparisons agree with those of the slices.
    bytes: [u8; Self::SIZE_LIMIT],
    size: u8,
}

impl ServerId {
    /// The largest server identifier, in bytes: the 19 bytes a configuration may encode, less the smallest nonce.
    pub const SIZE_LIMIT: usize = 15;

    /// Copies `bytes`, or returns `None` if they are empty or more than [`SIZE_LIMIT`](Self::SIZE_LIMIT).
    pub fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let mut identifier = Self {
            bytes: [0; Self::SIZE_LIMIT],
            size: bytes.len() as u8,
        };
        identifier
            .bytes
            .get_mut(..bytes.len())?
            .copy_from_slice(bytes);
        Some(identifier)
    }

    /// The first `size` of `bytes`, `size` being 1 to [`SIZE_LIMIT`](Self::SIZE_LIMIT), which a configuration has checked.
    #[inline]
    pub(crate) fn from_prefix(bytes: &[u8], size: usize) -> Self {
        let mut identifier = Self {
            bytes: [0; Self::SIZE_LIMIT],
            size: size as u8,
        };
        identifier.bytes[..size].copy_from_slice(&bytes[..size]);
        identifier
    }

    /// The first `size` bytes of `block`, which must be zero after them, `size` being 1 to [`SIZE_LIMIT`](Self::SIZE_LIMIT), as a configuration has checked.
    #[inline]
    pub(crate) fn from_block(block: [u8; 16], size: usize) -> Self {
        debug_assert!(block[size..].iter().all(|&byte| byte == 0));
        let [bytes @ .., _] = block;
        Self {
            bytes,
            size: size as u8,
        }
    }

    /// The identifier's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.size)]
    }
}

impl AsRef<[u8]> for ServerId {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for ServerId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::hex::debug(formatter, "ServerId", self.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::ServerId;
    use std::format;

    #[test]
    fn holds_one_to_fifteen_bytes() {
        let bytes: [u8; 16] = core::array::from_fn(|index| index as u8);
        assert_eq!(ServerId::new(&[]), None);
        for size in 1..=15 {
            let identifier = ServerId::new(&bytes[..size]).unwrap();
            assert_eq!(identifier.as_bytes(), &bytes[..size]);
            assert_eq!(identifier.as_ref(), &bytes[..size]);
        }
        assert_eq!(ServerId::new(&bytes), None);
        assert!(ServerId::new(&[1]).unwrap() < ServerId::new(&[1, 0]).unwrap());
    }

    #[test]
    fn debug_shows_hexadecimal() {
        assert_eq!(
            format!("{:?}", ServerId::new(&[0xed, 0x79]).unwrap()),
            "ServerId(ed79)"
        );
    }
}
