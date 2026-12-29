// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Connection identifiers, [RFC 9000 §5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1).

use core::borrow::Borrow;
use core::hash::{Hash, Hasher};
use core::{fmt, ops::Deref};

/// A connection identifier of at most [`SIZE_LIMIT`](Self::SIZE_LIMIT) bytes, the limit of QUIC versions 1 and 2, held inline.
///
/// Identifiers may be empty, when an endpoint chooses not to be addressed by one ([RFC 9000 §5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1)). Ordering, equality and hashing are those of the bytes, so that a map keyed by identifiers finds one by its bytes, as a datagram holds them.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConnectionId {
    // Bytes past `size` are zero, so the derived comparisons agree with those of the slices.
    bytes: [u8; Self::SIZE_LIMIT],
    size: u8,
}

impl ConnectionId {
    /// The largest identifier QUIC versions 1 and 2 allow, in bytes.
    pub const SIZE_LIMIT: usize = 20;

    /// The empty identifier.
    pub const EMPTY: ConnectionId = ConnectionId {
        bytes: [0; Self::SIZE_LIMIT],
        size: 0,
    };

    /// Copies `bytes`, or returns `None` if there are more than [`SIZE_LIMIT`](Self::SIZE_LIMIT).
    #[inline]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut identifier = Self::EMPTY;
        identifier
            .bytes
            .get_mut(..bytes.len())?
            .copy_from_slice(bytes);
        identifier.size = bytes.len() as u8;
        Some(identifier)
    }

    /// Takes `bytes` whole, the identifier being its first `size`; the bytes after them must be zero.
    #[inline]
    pub(crate) fn from_parts(bytes: [u8; Self::SIZE_LIMIT], size: usize) -> Self {
        debug_assert!(size <= Self::SIZE_LIMIT && bytes[size..].iter().all(|&byte| byte == 0));
        Self {
            bytes,
            size: size as u8,
        }
    }

    /// The identifier's bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.size)]
    }
}

impl Default for ConnectionId {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl Deref for ConnectionId {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Hash for ConnectionId {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl Borrow<[u8]> for ConnectionId {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for ConnectionId {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl TryFrom<&[u8]> for ConnectionId {
    type Error = ConnectionIdSizeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::new(bytes).ok_or(ConnectionIdSizeError)
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::hex::debug(formatter, "ConnectionId", self.as_bytes())
    }
}

/// Bytes too many for a [`ConnectionId`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionIdSizeError;

impl fmt::Display for ConnectionIdSizeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("connection identifier longer than 20 bytes")
    }
}

impl core::error::Error for ConnectionIdSizeError {}

#[cfg(test)]
mod tests {
    use super::{ConnectionId, ConnectionIdSizeError};
    use core::hash::BuildHasher;
    use std::collections::{BTreeSet, HashMap, hash_map::RandomState};
    use std::format;

    #[test]
    fn holds_up_to_twenty_bytes() {
        let bytes: [u8; 21] = core::array::from_fn(|index| index as u8 + 1);
        for size in 0..=20 {
            let identifier = ConnectionId::new(&bytes[..size]).unwrap();
            assert_eq!(identifier.as_bytes(), &bytes[..size]);
            assert_eq!(&*identifier, &bytes[..size]);
            assert_eq!(identifier.as_ref(), &bytes[..size]);
            assert_eq!(identifier.len(), size);
        }
        assert_eq!(ConnectionId::new(&bytes), None);
        assert_eq!(
            ConnectionId::try_from(&bytes[..]),
            Err(ConnectionIdSizeError)
        );
        assert_eq!(
            ConnectionId::try_from(&bytes[..3]).unwrap().as_bytes(),
            &[1, 2, 3]
        );
        assert_eq!(ConnectionId::default(), ConnectionId::EMPTY);
        assert!(ConnectionId::EMPTY.is_empty());
        assert_eq!(
            format!("{ConnectionIdSizeError}"),
            "connection identifier longer than 20 bytes"
        );
    }

    #[test]
    fn compares_as_its_bytes() {
        let slices: [&[u8]; 8] = [&[], &[0], &[0, 0], &[1], &[1, 0], &[1, 0, 5], &[1, 5], &[2]];
        let identifiers: BTreeSet<ConnectionId> = slices
            .iter()
            .map(|bytes| ConnectionId::new(bytes).unwrap())
            .collect();
        let ordered: std::vec::Vec<&[u8]> = identifiers
            .iter()
            .map(|identifier| identifier.as_bytes())
            .collect();
        assert_eq!(ordered, slices);
        assert_ne!(ConnectionId::new(&[0]), ConnectionId::new(&[]));
        // A map finds identifiers by their bytes, which hash alike.
        let state = RandomState::new();
        let map: HashMap<ConnectionId, usize> = identifiers.iter().copied().zip(0..).collect();
        for (bytes, index) in slices.iter().zip(0..) {
            let identifier = ConnectionId::new(bytes).unwrap();
            assert_eq!(state.hash_one(identifier), state.hash_one(*bytes));
            assert_eq!(map.get(*bytes), Some(&index));
        }
        assert_eq!(map.get(&[3][..]), None);
    }

    #[test]
    fn debug_shows_hexadecimal() {
        assert_eq!(
            format!("{:?}", ConnectionId::new(&[0x0a, 0xff]).unwrap()),
            "ConnectionId(0aff)"
        );
    }
}
