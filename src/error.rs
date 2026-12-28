// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The transport error codes a CONNECTION_CLOSE frame of type 0x1c carries ([RFC 9000 §20.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-20.1)).

use core::fmt;

/// A transport error code: one of RFC 9000's, a TLS alert as `CRYPTO_ERROR`, or another a peer sent.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TransportErrorCode(pub u64);

impl TransportErrorCode {
    /// The connection is closing without an error.
    pub const NO_ERROR: Self = Self(0x00);
    /// The endpoint met an error it cannot continue from.
    pub const INTERNAL_ERROR: Self = Self(0x01);
    /// The server refuses the connection.
    pub const CONNECTION_REFUSED: Self = Self(0x02);
    /// The peer sent more data than it was allowed.
    pub const FLOW_CONTROL_ERROR: Self = Self(0x03);
    /// The peer opened more streams than it was allowed.
    pub const STREAM_LIMIT_ERROR: Self = Self(0x04);
    /// A frame arrived for a stream in a state that does not allow it.
    pub const STREAM_STATE_ERROR: Self = Self(0x05);
    /// A stream's final size changed, or data arrived past it.
    pub const FINAL_SIZE_ERROR: Self = Self(0x06);
    /// A frame was malformed, or of an unknown type.
    pub const FRAME_ENCODING_ERROR: Self = Self(0x07);
    /// The peer's transport parameters were malformed, missing or invalid.
    pub const TRANSPORT_PARAMETER_ERROR: Self = Self(0x08);
    /// The peer provided more connection identifiers than were allowed.
    pub const CONNECTION_ID_LIMIT_ERROR: Self = Self(0x09);
    /// The peer violated the protocol in a way no more specific code covers.
    pub const PROTOCOL_VIOLATION: Self = Self(0x0a);
    /// A server received an invalid Retry or `NEW_TOKEN` token.
    pub const INVALID_TOKEN: Self = Self(0x0b);
    /// The application or application protocol closed the connection, sent in place of an application CONNECTION_CLOSE frame before 1-RTT keys.
    pub const APPLICATION_ERROR: Self = Self(0x0c);
    /// The peer sent more CRYPTO data than can be buffered.
    pub const CRYPTO_BUFFER_EXCEEDED: Self = Self(0x0d);
    /// A key update failed.
    pub const KEY_UPDATE_ERROR: Self = Self(0x0e);
    /// The confidentiality or integrity limit of the AEAD was reached.
    pub const AEAD_LIMIT_REACHED: Self = Self(0x0f);
    /// No network path could carry the connection.
    pub const NO_VIABLE_PATH: Self = Self(0x10);
    /// Version negotiation failed or was tampered with ([RFC 9368 §10.2](https://www.rfc-editor.org/rfc/rfc9368.html#section-10.2)).
    pub const VERSION_NEGOTIATION_ERROR: Self = Self(0x11);

    /// The `CRYPTO_ERROR` code for the TLS alert `alert`: `0x0100` plus its value.
    pub const fn crypto(alert: u8) -> Self {
        Self(0x0100 | alert as u64)
    }

    /// The TLS alert of a `CRYPTO_ERROR` code, or `None` for other codes.
    pub const fn alert(self) -> Option<u8> {
        if self.0 >> 8 == 1 {
            Some(self.0 as u8)
        } else {
            None
        }
    }
}

impl fmt::Display for TransportErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: [&str; 18] = [
            "NO_ERROR",
            "INTERNAL_ERROR",
            "CONNECTION_REFUSED",
            "FLOW_CONTROL_ERROR",
            "STREAM_LIMIT_ERROR",
            "STREAM_STATE_ERROR",
            "FINAL_SIZE_ERROR",
            "FRAME_ENCODING_ERROR",
            "TRANSPORT_PARAMETER_ERROR",
            "CONNECTION_ID_LIMIT_ERROR",
            "PROTOCOL_VIOLATION",
            "INVALID_TOKEN",
            "APPLICATION_ERROR",
            "CRYPTO_BUFFER_EXCEEDED",
            "KEY_UPDATE_ERROR",
            "AEAD_LIMIT_REACHED",
            "NO_VIABLE_PATH",
            "VERSION_NEGOTIATION_ERROR",
        ];
        if let Some(name) = usize::try_from(self.0)
            .ok()
            .and_then(|index| NAMES.get(index))
        {
            formatter.write_str(name)
        } else if let Some(alert) = self.alert() {
            write!(formatter, "CRYPTO_ERROR({alert})")
        } else {
            write!(formatter, "{:#x}", self.0)
        }
    }
}
