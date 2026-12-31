// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Transport parameters, which each endpoint sends in its TLS handshake ([RFC 9000 §18](https://www.rfc-editor.org/rfc/rfc9000.html#section-18)), with `max_datagram_frame_size` ([RFC 9221 §3](https://www.rfc-editor.org/rfc/rfc9221.html#section-3)) and `grease_quic_bit` ([RFC 9287 §3](https://www.rfc-editor.org/rfc/rfc9287.html#section-3)).
//!
//! Parameters this endpoint does not know, including the reserved ones peers send to exercise that rule, are ignored, as are `version_information` ([RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html)) until compatible version negotiation is supported. Once the handshake yields the peer's parameters, [`check_client_connection_ids`](TransportParameters::check_client_connection_ids) and [`check_server_connection_ids`](TransportParameters::check_server_connection_ids) check that the connection identifiers they carry are those its packets used ([RFC 9000 §7.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.3)).

use crate::{TransportErrorCode, frame::RESET_TOKEN_SIZE};
use base_quic_wire::{ConnectionId, VarInt};
use core::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
};

const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
const MAX_IDLE_TIMEOUT: u64 = 0x01;
const STATELESS_RESET_TOKEN: u64 = 0x02;
const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const INITIAL_MAX_DATA: u64 = 0x04;
const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const ACK_DELAY_EXPONENT: u64 = 0x0a;
const MAX_ACK_DELAY: u64 = 0x0b;
const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const PREFERRED_ADDRESS: u64 = 0x0d;
const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const GREASE_QUIC_BIT: u64 = 0x2ab2;

/// The default `max_udp_payload_size`, and the largest UDP payload, in bytes.
const DEFAULT_MAX_UDP_PAYLOAD_SIZE: u64 = 65527;

/// The smallest `max_udp_payload_size` allowed, in bytes.
const MAX_UDP_PAYLOAD_SIZE_FLOOR: u64 = 1200;

/// The largest `ack_delay_exponent` allowed.
const ACK_DELAY_EXPONENT_LIMIT: u8 = 20;

/// The bound below which `max_ack_delay` must be, in milliseconds.
const MAX_ACK_DELAY_BOUND: u64 = 1 << 14;

/// The largest stream count allowed.
const STREAM_COUNT_LIMIT: u64 = 1 << 60;

/// The size of a `preferred_address` before its connection identifier, and after it, in bytes.
const PREFERRED_ADDRESS_FIXED_SIZE: usize = 4 + 2 + 16 + 2 + 1 + RESET_TOKEN_SIZE;

/// Which endpoint sent the parameters.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Role {
    /// The client.
    Client,
    /// The server, which alone may send `original_destination_connection_id`, `stateless_reset_token`, `preferred_address` and `retry_source_connection_id`.
    Server,
}

/// An endpoint's transport parameters, with the protocol's defaults for those it leaves out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportParameters {
    /// The destination identifier of the client's first Initial packet; a server's only.
    pub original_destination_connection_id: Option<ConnectionId>,
    /// The idle timeout, in milliseconds, or 0 for none.
    pub max_idle_timeout: u64,
    /// The stateless reset token of the server's handshake identifier; a server's only.
    pub stateless_reset_token: Option<[u8; RESET_TOKEN_SIZE]>,
    /// The largest UDP payload the endpoint receives, in bytes, at least 1200; values above 65527, the largest a UDP datagram carries, are allowed and mean no limit beyond it.
    pub max_udp_payload_size: u64,
    /// The connection's initial data limit, in bytes.
    pub initial_max_data: u64,
    /// The initial data limit of bidirectional streams the endpoint opens, in bytes.
    pub initial_max_stream_data_bidi_local: u64,
    /// The initial data limit of bidirectional streams the peer opens, in bytes.
    pub initial_max_stream_data_bidi_remote: u64,
    /// The initial data limit of unidirectional streams the peer opens, in bytes.
    pub initial_max_stream_data_uni: u64,
    /// The count of bidirectional streams the peer may open, at most 2^60.
    ///
    /// A connection keeps about 350 bytes for each stream the peer opens, and about 1 KB once data has arrived out of order on it, and a frame for a stream opens those before it of its kind, so one frame can have it keep this many times the first ([RFC 9000 §3.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2)). Streams are not yet freed when they end, and the limit not raised, so this is also the most the peer opens over the connection's life.
    pub initial_max_streams_bidi: u64,
    /// The count of unidirectional streams the peer may open, at most 2^60, which costs memory as [`initial_max_streams_bidi`](Self::initial_max_streams_bidi) does.
    pub initial_max_streams_uni: u64,
    /// The exponent that scales ACK delays, at most 20.
    pub ack_delay_exponent: u8,
    /// The longest the endpoint delays acknowledgments, in milliseconds, below 2^14.
    pub max_ack_delay: u64,
    /// Whether the endpoint refuses migration to another address during the connection.
    pub disable_active_migration: bool,
    /// A server's address for the client to migrate to after the handshake; a server's only.
    pub preferred_address: Option<PreferredAddress>,
    /// The count of connection identifiers the endpoint keeps from its peer, at least 2.
    pub active_connection_id_limit: u64,
    /// The source identifier of the endpoint's first Initial packet.
    pub initial_source_connection_id: Option<ConnectionId>,
    /// The source identifier of the server's Retry packet, if it sent one; a server's only.
    pub retry_source_connection_id: Option<ConnectionId>,
    /// The largest DATAGRAM frame the endpoint receives, in bytes, or `None` if it receives none, which a peer also says by sending 0 ([RFC 9221 §3](https://www.rfc-editor.org/rfc/rfc9221.html#section-3)), so that `Some` is never 0.
    pub max_datagram_frame_size: Option<u64>,
    /// Whether the endpoint accepts packets with the fixed bit cleared.
    pub grease_quic_bit: bool,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            original_destination_connection_id: None,
            max_idle_timeout: 0,
            stateless_reset_token: None,
            max_udp_payload_size: DEFAULT_MAX_UDP_PAYLOAD_SIZE,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            preferred_address: None,
            active_connection_id_limit: 2,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
            max_datagram_frame_size: None,
            grease_quic_bit: false,
        }
    }
}

/// A server's preferred address ([RFC 9000 §18.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2)), with the connection identifier and reset token to use there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreferredAddress {
    /// The IPv4 address, or `None`, sent as all zeros, which is how an unspecified address with port 0 reads back, and so is refused when written.
    pub ipv4: Option<SocketAddrV4>,
    /// The IPv6 address, or `None`, sent as all zeros, which is how an unspecified address with port 0 reads back, and so is refused when written. The parameter carries no flow label or scope, which read back as 0, and so are refused when written if not 0.
    pub ipv6: Option<SocketAddrV6>,
    /// The connection identifier, never empty.
    pub connection_id: ConnectionId,
    /// The identifier's stateless reset token.
    pub stateless_reset_token: [u8; RESET_TOKEN_SIZE],
}

impl TransportParameters {
    /// Reads the parameters `sender` sent.
    ///
    /// # Errors
    ///
    /// [`TransportParameterError`] if a parameter is truncated, malformed, out of range, repeated, or one only a server may send came from a client.
    pub fn parse(input: &[u8], sender: Role) -> Result<Self, TransportParameterError> {
        let mut parameters = Self::default();
        let mut seen = 0u64;
        let mut input = input;
        while !input.is_empty() {
            let (id, value, rest) = split_parameter(input)?;
            input = rest;
            let error = |kind| TransportParameterError { id, kind };
            // Known identifiers below 64 are tracked by bit, and the others by their field.
            let bit = match id {
                0..=0x10 => 1u64 << id,
                MAX_DATAGRAM_FRAME_SIZE => 1 << 0x20,
                GREASE_QUIC_BIT => 1 << 0x21,
                _ => continue,
            };
            if seen & bit != 0 {
                return Err(error(TransportParameterErrorKind::Duplicate));
            }
            seen |= bit;
            if sender == Role::Client
                && matches!(
                    id,
                    ORIGINAL_DESTINATION_CONNECTION_ID
                        | STATELESS_RESET_TOKEN
                        | PREFERRED_ADDRESS
                        | RETRY_SOURCE_CONNECTION_ID
                )
            {
                return Err(error(TransportParameterErrorKind::ServerOnly));
            }
            parameters.set(id, value).map_err(error)?;
        }
        Ok(parameters)
    }

    fn set(&mut self, id: u64, value: &[u8]) -> Result<(), TransportParameterErrorKind> {
        use TransportParameterErrorKind::{Invalid, Malformed};
        match id {
            ORIGINAL_DESTINATION_CONNECTION_ID => {
                self.original_destination_connection_id = Some(connection_id(value)?);
            }
            MAX_IDLE_TIMEOUT => self.max_idle_timeout = integer(value)?,
            STATELESS_RESET_TOKEN => {
                self.stateless_reset_token = Some(value.try_into().map_err(|_| Malformed)?);
            }
            MAX_UDP_PAYLOAD_SIZE => {
                self.max_udp_payload_size = integer(value)?;
                if self.max_udp_payload_size < MAX_UDP_PAYLOAD_SIZE_FLOOR {
                    return Err(Invalid);
                }
            }
            INITIAL_MAX_DATA => self.initial_max_data = integer(value)?,
            INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                self.initial_max_stream_data_bidi_local = integer(value)?;
            }
            INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                self.initial_max_stream_data_bidi_remote = integer(value)?;
            }
            INITIAL_MAX_STREAM_DATA_UNI => self.initial_max_stream_data_uni = integer(value)?,
            INITIAL_MAX_STREAMS_BIDI => self.initial_max_streams_bidi = stream_count(value)?,
            INITIAL_MAX_STREAMS_UNI => self.initial_max_streams_uni = stream_count(value)?,
            ACK_DELAY_EXPONENT => {
                self.ack_delay_exponent = u8::try_from(integer(value)?)
                    .ok()
                    .filter(|&exponent| exponent <= ACK_DELAY_EXPONENT_LIMIT)
                    .ok_or(Invalid)?;
            }
            MAX_ACK_DELAY => {
                self.max_ack_delay = integer(value)?;
                if self.max_ack_delay >= MAX_ACK_DELAY_BOUND {
                    return Err(Invalid);
                }
            }
            DISABLE_ACTIVE_MIGRATION => self.disable_active_migration = flag(value)?,
            PREFERRED_ADDRESS => self.preferred_address = Some(preferred_address(value)?),
            ACTIVE_CONNECTION_ID_LIMIT => {
                self.active_connection_id_limit = integer(value)?;
                if self.active_connection_id_limit < 2 {
                    return Err(Invalid);
                }
            }
            INITIAL_SOURCE_CONNECTION_ID => {
                self.initial_source_connection_id = Some(connection_id(value)?);
            }
            RETRY_SOURCE_CONNECTION_ID => {
                self.retry_source_connection_id = Some(connection_id(value)?);
            }
            // 0 means no DATAGRAM frames, as leaving the parameter out does.
            MAX_DATAGRAM_FRAME_SIZE => {
                self.max_datagram_frame_size = Some(integer(value)?).filter(|&size| size != 0);
            }
            // The only other identifier `parse` passes on.
            _ => self.grease_quic_bit = flag(value)?,
        }
        Ok(())
    }

    /// Writes the parameters at the start of `output`, leaving out those at their defaults, and returns their size, or `None` if they do not fit or a value is one `parse` would refuse or read back differently. On `None`, part of them may have been written.
    pub fn encode(&self, output: &mut [u8]) -> Option<usize> {
        // Out-of-range values are refused, so that what is written always reads back.
        if self.max_udp_payload_size < MAX_UDP_PAYLOAD_SIZE_FLOOR
            || self.initial_max_streams_bidi > STREAM_COUNT_LIMIT
            || self.initial_max_streams_uni > STREAM_COUNT_LIMIT
            || self.ack_delay_exponent > ACK_DELAY_EXPONENT_LIMIT
            || self.max_ack_delay >= MAX_ACK_DELAY_BOUND
            || self.active_connection_id_limit < 2
            || self.max_datagram_frame_size == Some(0)
        {
            return None;
        }
        let defaults = Self::default();
        let mut writer = Writer { output, at: 0 };
        if let Some(id) = &self.original_destination_connection_id {
            writer.bytes(ORIGINAL_DESTINATION_CONNECTION_ID, id)?;
        }
        for (id, value, default) in [
            (
                MAX_IDLE_TIMEOUT,
                self.max_idle_timeout,
                defaults.max_idle_timeout,
            ),
            (
                MAX_UDP_PAYLOAD_SIZE,
                self.max_udp_payload_size,
                defaults.max_udp_payload_size,
            ),
            (INITIAL_MAX_DATA, self.initial_max_data, 0),
            (
                INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                self.initial_max_stream_data_bidi_local,
                0,
            ),
            (
                INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                self.initial_max_stream_data_bidi_remote,
                0,
            ),
            (
                INITIAL_MAX_STREAM_DATA_UNI,
                self.initial_max_stream_data_uni,
                0,
            ),
            (INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi, 0),
            (INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni, 0),
            (ACK_DELAY_EXPONENT, u64::from(self.ack_delay_exponent), 3),
            (MAX_ACK_DELAY, self.max_ack_delay, defaults.max_ack_delay),
            (
                ACTIVE_CONNECTION_ID_LIMIT,
                self.active_connection_id_limit,
                2,
            ),
        ] {
            if value != default {
                writer.integer(id, value)?;
            }
        }
        if let Some(token) = &self.stateless_reset_token {
            writer.bytes(STATELESS_RESET_TOKEN, token)?;
        }
        if self.disable_active_migration {
            writer.bytes(DISABLE_ACTIVE_MIGRATION, &[])?;
        }
        if let Some(address) = &self.preferred_address {
            // What would not read back the same is refused.
            if address.connection_id.is_empty()
                || address
                    .ipv4
                    .is_some_and(|ipv4| ipv4.ip().is_unspecified() && ipv4.port() == 0)
                || address.ipv6.is_some_and(|ipv6| {
                    (ipv6.ip().is_unspecified() && ipv6.port() == 0)
                        || ipv6.flowinfo() != 0
                        || ipv6.scope_id() != 0
                })
            {
                return None;
            }
            let mut value = [0u8; PREFERRED_ADDRESS_FIXED_SIZE + ConnectionId::SIZE_LIMIT];
            let ipv4 = address
                .ipv4
                .unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
            let ipv6 = address
                .ipv6
                .unwrap_or(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
            value[..4].copy_from_slice(&ipv4.ip().octets());
            value[4..6].copy_from_slice(&ipv4.port().to_be_bytes());
            value[6..22].copy_from_slice(&ipv6.ip().octets());
            value[22..24].copy_from_slice(&ipv6.port().to_be_bytes());
            let size = address.connection_id.len();
            value[24] = size as u8;
            value[25..25 + size].copy_from_slice(&address.connection_id);
            value[25 + size..25 + size + RESET_TOKEN_SIZE]
                .copy_from_slice(&address.stateless_reset_token);
            writer.bytes(
                PREFERRED_ADDRESS,
                &value[..PREFERRED_ADDRESS_FIXED_SIZE + size],
            )?;
        }
        if let Some(id) = &self.initial_source_connection_id {
            writer.bytes(INITIAL_SOURCE_CONNECTION_ID, id)?;
        }
        if let Some(id) = &self.retry_source_connection_id {
            writer.bytes(RETRY_SOURCE_CONNECTION_ID, id)?;
        }
        if let Some(size) = self.max_datagram_frame_size {
            writer.integer(MAX_DATAGRAM_FRAME_SIZE, size)?;
        }
        if self.grease_quic_bit {
            writer.bytes(GREASE_QUIC_BIT, &[])?;
        }
        Some(writer.at)
    }

    /// Checks a client's parameters, as a server does once it has them: `initial_source_connection_id` must be `initial_source`, the source identifier of the client's first Initial packet ([RFC 9000 §7.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.3)).
    ///
    /// # Errors
    ///
    /// `TRANSPORT_PARAMETER_ERROR`, to close the connection with, if it is absent or differs.
    pub fn check_client_connection_ids(
        &self,
        initial_source: &[u8],
    ) -> Result<(), TransportErrorCode> {
        matches(
            self.initial_source_connection_id.as_ref(),
            Some(initial_source),
        )
    }

    /// Checks a server's parameters, as a client does once it has them: `initial_source_connection_id` must be `initial_source`, the source identifier of the server's first Initial packet; `original_destination_connection_id` must be `original_destination`, the destination identifier of the client's first Initial packet; and `retry_source_connection_id` must be `retry_source`, the source identifier of the Retry packet the client accepted, and absent if it accepted none ([RFC 9000 §7.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.3)).
    ///
    /// # Errors
    ///
    /// `TRANSPORT_PARAMETER_ERROR`, to close the connection with, if one is absent, differs, or is present without a Retry.
    pub fn check_server_connection_ids(
        &self,
        initial_source: &[u8],
        original_destination: &[u8],
        retry_source: Option<&[u8]>,
    ) -> Result<(), TransportErrorCode> {
        matches(
            self.initial_source_connection_id.as_ref(),
            Some(initial_source),
        )?;
        matches(
            self.original_destination_connection_id.as_ref(),
            Some(original_destination),
        )?;
        matches(self.retry_source_connection_id.as_ref(), retry_source)
    }
}

/// Whether a connection identifier parameter is `expected`: both absent, or both present and equal.
fn matches(
    parameter: Option<&ConnectionId>,
    expected: Option<&[u8]>,
) -> Result<(), TransportErrorCode> {
    if parameter.map(ConnectionId::as_bytes) == expected {
        Ok(())
    } else {
        Err(TransportErrorCode::TRANSPORT_PARAMETER_ERROR)
    }
}

/// The identifier, value and rest of the parameter at the start of `input`.
fn split_parameter(input: &[u8]) -> Result<(u64, &[u8], &[u8]), TransportParameterError> {
    let malformed = |id| TransportParameterError {
        id,
        kind: TransportParameterErrorKind::Malformed,
    };
    let (id, id_size) = VarInt::decode(input).ok_or(malformed(0))?;
    let id = id.value();
    let input = &input[id_size..];
    let (size, size_size) = VarInt::decode(input).ok_or(malformed(id))?;
    let input = &input[size_size..];
    let size = usize::try_from(size.value())
        .ok()
        .filter(|&size| size <= input.len())
        .ok_or(malformed(id))?;
    let (value, rest) = input.split_at(size);
    Ok((id, value, rest))
}

/// A parameter whose value is one variable-length integer, filling it.
fn integer(value: &[u8]) -> Result<u64, TransportParameterErrorKind> {
    match VarInt::decode(value) {
        Some((integer, size)) if size == value.len() => Ok(integer.value()),
        _ => Err(TransportParameterErrorKind::Malformed),
    }
}

fn stream_count(value: &[u8]) -> Result<u64, TransportParameterErrorKind> {
    let count = integer(value)?;
    if count > STREAM_COUNT_LIMIT {
        return Err(TransportParameterErrorKind::Invalid);
    }
    Ok(count)
}

/// A parameter with no value, which is present.
fn flag(value: &[u8]) -> Result<bool, TransportParameterErrorKind> {
    if value.is_empty() {
        Ok(true)
    } else {
        Err(TransportParameterErrorKind::Malformed)
    }
}

fn connection_id(value: &[u8]) -> Result<ConnectionId, TransportParameterErrorKind> {
    ConnectionId::new(value).ok_or(TransportParameterErrorKind::Invalid)
}

fn preferred_address(value: &[u8]) -> Result<PreferredAddress, TransportParameterErrorKind> {
    use TransportParameterErrorKind::{Invalid, Malformed};
    let size = usize::from(*value.get(24).ok_or(Malformed)?);
    if value.len() != PREFERRED_ADDRESS_FIXED_SIZE + size {
        return Err(Malformed);
    }
    // A server whose identifiers are empty may not offer a preferred address.
    if size == 0 {
        return Err(Invalid);
    }
    let ipv4 = SocketAddrV4::new(
        Ipv4Addr::new(value[0], value[1], value[2], value[3]),
        u16::from_be_bytes([value[4], value[5]]),
    );
    let mut ipv6 = [0u8; 16];
    ipv6.copy_from_slice(&value[6..22]);
    let ipv6 = SocketAddrV6::new(
        Ipv6Addr::from(ipv6),
        u16::from_be_bytes([value[22], value[23]]),
        0,
        0,
    );
    let mut stateless_reset_token = [0u8; RESET_TOKEN_SIZE];
    stateless_reset_token.copy_from_slice(&value[25 + size..]);
    Ok(PreferredAddress {
        ipv4: (!ipv4.ip().is_unspecified() || ipv4.port() != 0).then_some(ipv4),
        ipv6: (!ipv6.ip().is_unspecified() || ipv6.port() != 0).then_some(ipv6),
        connection_id: connection_id(&value[25..25 + size])?,
        stateless_reset_token,
    })
}

struct Writer<'o> {
    output: &'o mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn varint(&mut self, value: VarInt) -> Option<()> {
        self.at += value.encode(&mut self.output[self.at..])?;
        Some(())
    }

    /// The identifier, and the size of a value: the identifiers are below 2^32, and no value is longer than a preferred address.
    fn small(&mut self, value: u64) -> Option<()> {
        self.varint(VarInt::from_u32(value as u32))
    }

    fn integer(&mut self, id: u64, value: u64) -> Option<()> {
        let value = VarInt::new(value)?;
        self.small(id)?;
        self.small(value.size() as u64)?;
        self.varint(value)
    }

    fn bytes(&mut self, id: u64, value: &[u8]) -> Option<()> {
        self.small(id)?;
        self.small(value.len() as u64)?;
        self.output[self.at..]
            .get_mut(..value.len())?
            .copy_from_slice(value);
        self.at += value.len();
        Some(())
    }
}

/// A transport parameter that could not be accepted, which closes the connection with `TRANSPORT_PARAMETER_ERROR`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TransportParameterError {
    /// The parameter's identifier, or 0 if it could not be read.
    pub id: u64,
    /// What was wrong.
    pub kind: TransportParameterErrorKind,
}

impl TransportParameterError {
    /// The transport error code to close the connection with.
    pub fn code(&self) -> TransportErrorCode {
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR
    }
}

impl fmt::Display for TransportParameterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let description = match self.kind {
            TransportParameterErrorKind::Malformed => "malformed",
            TransportParameterErrorKind::Invalid => "out of range",
            TransportParameterErrorKind::Duplicate => "repeated",
            TransportParameterErrorKind::ServerOnly => "sent by a client, but a server's only",
        };
        write!(
            formatter,
            "transport parameter {:#x} {description}",
            self.id
        )
    }
}

impl core::error::Error for TransportParameterError {}

/// What was wrong with a transport parameter.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TransportParameterErrorKind {
    /// It was truncated, or its value was not of its parameter's form.
    Malformed,
    /// Its value was outside its parameter's range.
    Invalid,
    /// It appeared more than once.
    Duplicate,
    /// A client sent a parameter only a server may send.
    ServerOnly,
}

#[cfg(test)]
mod tests;
