// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! QUIC versions, [RFC 8999 §5.1](https://www.rfc-editor.org/rfc/rfc8999.html#section-5.1) and [RFC 9000 §15](https://www.rfc-editor.org/rfc/rfc9000.html#section-15).

use core::fmt;

/// A QUIC version, the 32 bits after a long header's first octet.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Version(pub u32);

impl Version {
    /// Version 0, which only Version Negotiation packets carry.
    pub const NEGOTIATION: Version = Version(0);

    /// QUIC version 1, [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html).
    pub const V1: Version = Version(1);

    /// QUIC version 2, [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html).
    pub const V2: Version = Version(0x6b33_43cf);

    /// Whether this is one of the versions following the pattern `0x?a?a?a?a`, which are reserved so that endpoints exercise Version Negotiation and never mean an actual version.
    pub const fn is_reserved(self) -> bool {
        self.0 & 0x0f0f_0f0f == 0x0a0a_0a0a
    }

    /// The reserved version whose high nibbles are those of `bits`, for an endpoint to list or send so that peers keep ignoring versions they do not know. Choose `bits` at random.
    pub const fn reserved(bits: u32) -> Version {
        Version(bits & 0xf0f0_f0f0 | 0x0a0a_0a0a)
    }
}

impl fmt::Debug for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Version({:#010x})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::Version;

    #[test]
    fn reserved_versions_follow_the_pattern() {
        assert!(Version(0x0a0a_0a0a).is_reserved());
        assert!(Version(0x1a2a_3a4a).is_reserved());
        assert!(!Version::V1.is_reserved());
        assert!(!Version::V2.is_reserved());
        assert!(!Version::NEGOTIATION.is_reserved());
        assert!(!Version(0x0a0a_0a0b).is_reserved());
        for bits in [0, u32::MAX, 0x1234_5678, 0xdead_beef] {
            let version = Version::reserved(bits);
            assert!(version.is_reserved());
            assert_eq!(version.0 & 0xf0f0_f0f0, bits & 0xf0f0_f0f0);
        }
    }

    #[test]
    fn debug_shows_hexadecimal() {
        assert_eq!(std::format!("{:?}", Version::V2), "Version(0x6b3343cf)");
    }
}
