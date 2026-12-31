// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A QUIC connection over datagrams, without I/O: its handshake ([RFC 9000 §7](https://www.rfc-editor.org/rfc/rfc9000.html#section-7), [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)), the packets that carry it, and how it closes ([§10](https://www.rfc-editor.org/rfc/rfc9000.html#section-10)).
//!
//! A client starts a [`Connection`] with [`connect`](Connection::connect), and a server with [`accept`](Connection::accept) on a client's first Initial packet. The caller passes each datagram the connection receives to [`receive`](Connection::receive), except that a client passes one that starts with a Retry packet to [`receive_retry`](Connection::receive_retry). It reads the streams [`readable`](Connection::readable) gives with [`read`](Connection::read). After each datagram, after [`close`](Connection::close), [`ping`](Connection::ping) and `read`, and at each [`deadline`](Connection::deadline) once it has called [`on_deadline`](Connection::on_deadline), it calls [`send`](Connection::send) until it returns `None`, and sends each datagram it writes. Time is the caller's monotonic clock, as a [`Duration`] since an epoch of its choosing.
//!
//! # Packets
//!
//! A datagram's packets are read in order, each opened in place. Packets that cannot be read are dropped, as are those for another connection identifier, of another version, or that do not open, and those the RFCs say to drop. A frame the connection may not receive closes it. Each datagram sent carries a packet of every level with something to send, Initial first, and is padded to 1200 bytes if it holds an Initial packet a client sends or an ack-eliciting one a server sends ([§14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1)). Until a server validates the client's address it sends at most three times the bytes it has received ([§8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)).
//!
//! # So far
//!
//! There is no loss recovery: nothing lost is sent again, among it MAX_DATA and MAX_STREAM_DATA, and the probe timeout is RFC 9002's before any round trip is measured. A connection receives on the streams the peer opens ([`stream`](crate::stream)), but opens none and sends on none yet: it takes MAX_STREAM_DATA and STOP_SENDING for the peer's bidirectional streams without acting on them, and gives the peer no more streams than its transport parameters do. DATAGRAM frames are not yet carried, so a connection advertises none, and closes when the peer sends one. Connection identifiers beyond the first, paths, tokens for later connections and compatible version negotiation ([RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html)) come later: a client that receives Version Negotiation closes, and connecting again with another version is its caller's.

use crate::TransportErrorCode;
use crate::ack::ReceivedPackets;
use crate::crypto::{Crypto, OpenError};
use crate::frame::{AckEncoding, ConnectionClose, Frame, Frames, PATH_DATA_SIZE, PacketKind};
use crate::protection::{PROTECTED_SIZE_LOWER_LIMIT, tls_version};
use crate::retry;
use crate::stream::{Read, ReadError, Refused, StreamId, Streams};
use crate::tls::{Level, QuicAccept, QuicConnect, QuicSession, TAG_SIZE};
use crate::transport_parameters::{Role, TransportParameters};
use crate::wire::{
    ConnectionId, Header, LongHeader, LongHeaderFields, LongHeaderLayout, LongPacket,
    LongPacketType, MINIMUM_INITIAL_DATAGRAM_SIZE, PacketNumber, ShortHeaderFields, VarInt,
    Version, VersionNegotiation,
};
use base_buffer::{BufferList, OwnedBuffer, SharedBuffer};
use std::io;
use std::time::Duration;

#[cfg(test)]
mod tests;

/// The size of every datagram sent: the smallest maximum datagram size, until path MTU discovery ([RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14)). [`Connection::send`] needs at least this much room.
pub const DATAGRAM_SIZE: usize = MINIMUM_INITIAL_DATAGRAM_SIZE;

/// The probe timeout before any round trip is measured: RFC 9002's initial RTT of 333 ms and four times half of it ([§6.2.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2.2)), until loss recovery measures its own.
const PROBE_TIMEOUT: Duration = Duration::from_millis(999);

/// The longest a connection waits for a packet before its handshake is confirmed, whatever the idle timeouts, so that a peer that stops part-way, or never existed, as when an attacker forges a client's first Initial packet, is forgotten; msquic's default.
const HANDSHAKE_IDLE_TIMEOUT_LIMIT: Duration = Duration::from_secs(10);

/// The size of the transport parameters a connection sends at most, well above what their fields take.
const PARAMETERS_SIZE_LIMIT: usize = 1024;

/// The shortest destination identifier a client may choose for its first Initial packet ([RFC 9000 §7.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2)).
const ORIGINAL_DESTINATION_SIZE_LOWER_LIMIT: usize = 8;

/// The ACK delay exponent of ACK frames in Initial and Handshake packets: the default, since the peer may not yet have this endpoint's transport parameters, and ignores those delays anyway ([RFC 9002 §5.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-5.3)).
const HANDSHAKE_ACK_DELAY_EXPONENT: u8 = 3;

/// The levels, in the order a datagram's packets are sent.
const LEVELS: [Level; 3] = [Level::Initial, Level::Handshake, Level::OneRtt];

/// Where a connection is in its life.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum State {
    /// The handshake is under way.
    Handshaking,
    /// The handshake is complete ([RFC 9001 §4.1.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1.1)); [`Connection::is_handshake_confirmed`] tells whether it is confirmed too.
    Established,
    /// The connection closed itself, and answers what it receives with CONNECTION_CLOSE for three probe timeouts ([RFC 9000 §10.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2.1)).
    Closing,
    /// The peer closed the connection, which sends nothing for three probe timeouts ([§10.2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2.2)).
    Draining,
    /// The connection is over, and its state may be discarded; [`Connection::error`] tells why.
    Closed,
}

/// What a CONNECTION_CLOSE frame carries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Close {
    /// The error code: a [`TransportErrorCode`]'s value for a transport close, otherwise the application's.
    pub error_code: u64,
    /// For a transport close, the type of the frame that caused it, 0 if none; `None` for an application close.
    pub frame_type: Option<u64>,
    /// A reason for people, which should be UTF-8.
    pub reason: Vec<u8>,
}

/// Why a connection closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionError {
    /// This endpoint closed it, sending this. A connection whose 1-RTT key reached its confidentiality limit with no key update permitted closes with `AEAD_LIMIT_REACHED` and sends nothing, since it may seal no more packets ([RFC 9001 §6.6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6.6)).
    Local(Close),
    /// The peer closed it, sending this.
    Remote(Close),
    /// Nothing arrived for the idle timeout ([RFC 9000 §10.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.1)), or for ten seconds before the handshake was confirmed, whatever the idle timeouts.
    IdleTimeout,
    /// The server answered a client with Version Negotiation that did not list the client's version ([RFC 9000 §6.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-6.2)). The versions it listed are in that datagram, which [`VersionNegotiation::parse`] reads.
    VersionNegotiation,
}

/// Where a connection is in closing.
#[derive(Debug)]
enum Phase {
    Open,
    /// Closing until `until`, sending `close` again when the count of datagrams received since reaches a power of two.
    Closing {
        close: Close,
        until: Duration,
        received_count: u64,
    },
    Draining {
        until: Duration,
    },
    Closed,
}

/// The state of one packet number space.
#[derive(Debug)]
struct Space {
    received: ReceivedPackets,
    /// The next packet number to send, and the largest the peer acknowledged.
    next: u64,
    largest_acknowledged: Option<PacketNumber>,
    /// The handshake data written at this level, from the start of its CRYPTO stream, and how much of it was sent.
    crypto: Vec<u8>,
    crypto_sent: usize,
}

impl Space {
    fn new() -> Self {
        Self {
            received: ReceivedPackets::new(),
            next: 0,
            largest_acknowledged: None,
            crypto: Vec::new(),
            crypto_sent: 0,
        }
    }
}

/// Why processing a datagram stopped.
enum Stop {
    /// Close with this error, caused by a frame of this type, or 0.
    Error {
        code: TransportErrorCode,
        frame_type: u64,
    },
    /// The peer closed the connection.
    Drain(Close),
}

impl From<TransportErrorCode> for Stop {
    fn from(code: TransportErrorCode) -> Self {
        Stop::Error {
            code,
            frame_type: 0,
        }
    }
}

/// A packet found in a datagram.
#[derive(Clone, Copy)]
struct Located {
    level: Level,
    packet_number_offset: usize,
    size: usize,
    /// A long header's source identifier.
    source: Option<ConnectionId>,
    /// Whether to drop it unopened.
    drop: bool,
}

/// A packet written into a datagram, to seal once the datagram is complete, and what sending it commits.
#[derive(Clone, Copy, Debug)]
struct Built {
    level: Level,
    start: usize,
    /// A long header's layout, whose Length field is filled once the payload's size is known.
    layout: Option<LongHeaderLayout>,
    packet_number: PacketNumber,
    packet_number_offset: usize,
    /// Where the payload ends, before the tag.
    payload_end: usize,
    ack: Option<AckEncoding>,
    crypto_end: Option<usize>,
    handshake_done: bool,
    ping: bool,
    path_response: bool,
    /// Whether it carried the connection's data limit, and how many of the streams' limits queued it took.
    data_limit: bool,
    stream_limit_count: usize,
    ack_eliciting: bool,
}

/// A packet opened in place, whose frames are yet to be processed.
#[derive(Clone, Copy)]
struct OpenedPacket {
    first_octet: u8,
    packet_number: PacketNumber,
    key_phase_started: bool,
    /// Where its frames lie in the datagram.
    plaintext: (usize, usize),
}

/// A QUIC connection.
pub struct Connection<S: QuicSession> {
    crypto: Crypto<S>,
    role: Role,
    version: Version,
    phase: Phase,
    error: Option<ConnectionError>,
    /// This endpoint's identifier, which the peer's packets carry as their destination.
    local_id: ConnectionId,
    /// The peer's identifier, which this endpoint's packets carry as their destination: for a client, the server's once it hears from it.
    remote_id: ConnectionId,
    /// The destination identifier of the client's first Initial packet, and of the Initial packets that the server receives before the client hears from it: after a Retry, its source identifier.
    original_destination: ConnectionId,
    initial_destination: ConnectionId,
    /// The source identifier of the Retry the client accepted, and its token, which the client's Initial packets carry.
    retry_source: Option<ConnectionId>,
    token: Vec<u8>,
    /// Whether a client has processed a packet from the server, which fixes the server's identifier and rules out a Retry.
    server_heard: bool,
    local_parameters: TransportParameters,
    peer_parameters: Option<TransportParameters>,
    spaces: [Space; 3],
    /// The bytes received and sent, for a server's amplification limit, until it validates the client's address.
    received_size: u64,
    sent_size: u64,
    address_validated: bool,
    /// Frames waiting for a 1-RTT packet.
    handshake_done_pending: bool,
    ping_pending: bool,
    path_response: Option<[u8; PATH_DATA_SIZE]>,
    /// When the idle timeout started, and whether sending an ack-eliciting packet restarts it, as the first since a packet was processed does.
    idle_start: Duration,
    idle_restart_on_send: bool,
    /// When to discard the 1-RTT keys of the previous key phase.
    previous_keys_until: Option<Duration>,
    /// Whether a CONNECTION_CLOSE is waiting to be sent.
    close_pending: bool,
    streams: Streams,
}

impl<S: QuicSession> Connection<S> {
    /// Starts a client's connection to the server named `server_name`, with `connector`, in `version`, sending `parameters` with `initial_source_connection_id` set to `local_id`, the identifier the server sends to. `original_destination` is the destination identifier of its first Initial packet, unpredictable and at least 8 bytes ([RFC 9000 §7.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2)).
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `version` is not 1 or 2, `original_destination` is shorter than 8 bytes, or `parameters` carry a server's parameter, advertise DATAGRAM frames, which the connection does not yet carry, or do not encode; the connector's error if it fails.
    pub fn connect<C: QuicConnect<Session = S>>(
        connector: &C,
        server_name: &str,
        version: Version,
        parameters: &TransportParameters,
        local_id: ConnectionId,
        original_destination: ConnectionId,
        time: Duration,
    ) -> io::Result<Self> {
        let tls = tls_version(version).ok_or_else(|| invalid("a version other than 1 or 2"))?;
        if original_destination.len() < ORIGINAL_DESTINATION_SIZE_LOWER_LIMIT {
            return Err(invalid(
                "an original destination identifier shorter than 8 bytes",
            ));
        }
        if parameters.original_destination_connection_id.is_some()
            || parameters.stateless_reset_token.is_some()
            || parameters.preferred_address.is_some()
            || parameters.retry_source_connection_id.is_some()
        {
            return Err(invalid("a server's transport parameter"));
        }
        let mut parameters = *parameters;
        parameters.initial_source_connection_id = Some(local_id);
        let mut encoded = [0; PARAMETERS_SIZE_LIMIT];
        let encoded = encode_parameters(&parameters, &mut encoded)?;
        let session = connector.connect(server_name, tls, encoded)?;
        let keys = connector.initial_keys(tls, &original_destination)?;
        let crypto = Crypto::new(Role::Client, session, keys);
        let mut connection = Self::new(
            crypto,
            Role::Client,
            version,
            parameters,
            local_id,
            original_destination,
            original_destination,
            time,
        );
        connection.write_handshake().expect(
            "nothing has been received, so no handshake data waits at a level the session leaves",
        );
        Ok(connection)
    }

    /// Starts a server's connection with `acceptor`, from `initial`, the long header of a client's first Initial packet, sending `parameters` with `initial_source_connection_id` set to `local_id`, the identifier the client sends to once it hears from the server, and the original destination and Retry source identifiers set as RFC 9000 §7.3 says. The caller then passes the datagram that carried `initial` to [`receive`](Self::receive).
    ///
    /// `retry` is the original destination identifier from the Retry token that `initial` carried, if it carried one that the server validated: the client's address is then validated, and `initial`'s destination identifier is the Retry's source identifier ([§8.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2)).
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `initial` is not of version 1 or 2, its identifiers are longer than 20 bytes, the original destination identifier is shorter than 8 bytes, or `parameters` advertise DATAGRAM frames or a preferred address, which the connection does not yet carry, or do not encode; the acceptor's error if it fails.
    pub fn accept<A: QuicAccept<Session = S>>(
        acceptor: &A,
        initial: &LongHeader<'_>,
        parameters: &TransportParameters,
        local_id: ConnectionId,
        retry: Option<ConnectionId>,
        time: Duration,
    ) -> io::Result<Self> {
        let version = initial.version();
        let tls = tls_version(version).ok_or_else(|| invalid("a version other than 1 or 2"))?;
        let (Some(destination), Some(source)) = (
            ConnectionId::new(initial.destination()),
            ConnectionId::new(initial.source()),
        ) else {
            return Err(invalid("an identifier longer than 20 bytes"));
        };
        let original_destination = retry.unwrap_or(destination);
        if original_destination.len() < ORIGINAL_DESTINATION_SIZE_LOWER_LIMIT {
            return Err(invalid(
                "an original destination identifier shorter than 8 bytes",
            ));
        }
        let mut parameters = *parameters;
        parameters.original_destination_connection_id = Some(original_destination);
        parameters.initial_source_connection_id = Some(local_id);
        parameters.retry_source_connection_id = retry.map(|_| destination);
        let mut encoded = [0; PARAMETERS_SIZE_LIMIT];
        let encoded = encode_parameters(&parameters, &mut encoded)?;
        let session = acceptor.accept(tls, encoded)?;
        let keys = acceptor.initial_keys(tls, &destination)?;
        let crypto = Crypto::new(Role::Server, session, keys);
        let mut connection = Self::new(
            crypto,
            Role::Server,
            version,
            parameters,
            local_id,
            source,
            original_destination,
            time,
        );
        connection.initial_destination = destination;
        connection.retry_source = retry.map(|_| destination);
        connection.address_validated = retry.is_some();
        Ok(connection)
    }

    /// Whether the connection processed a packet: one opened, whether or not it broke a rule. A server's connection that has not, after the datagram it was accepted from, holds nothing from the client.
    pub(crate) fn has_processed(&self) -> bool {
        !matches!(self.phase, Phase::Open) || self.spaces[0].received.largest().is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        crypto: Crypto<S>,
        role: Role,
        version: Version,
        local_parameters: TransportParameters,
        local_id: ConnectionId,
        remote_id: ConnectionId,
        original_destination: ConnectionId,
        time: Duration,
    ) -> Self {
        Self {
            crypto,
            role,
            version,
            phase: Phase::Open,
            error: None,
            local_id,
            remote_id,
            original_destination,
            initial_destination: original_destination,
            retry_source: None,
            token: Vec::new(),
            server_heard: false,
            local_parameters,
            peer_parameters: None,
            spaces: [Space::new(), Space::new(), Space::new()],
            received_size: 0,
            sent_size: 0,
            address_validated: role == Role::Client,
            handshake_done_pending: false,
            ping_pending: false,
            path_response: None,
            idle_start: time,
            idle_restart_on_send: true,
            previous_keys_until: None,
            close_pending: false,
            streams: Streams::new(role, &local_parameters),
        }
    }

    /// Where the connection is in its life.
    pub fn state(&self) -> State {
        match self.phase {
            Phase::Open if self.crypto.session().is_handshaking() => State::Handshaking,
            Phase::Open => State::Established,
            Phase::Closing { .. } => State::Closing,
            Phase::Draining { .. } => State::Draining,
            Phase::Closed => State::Closed,
        }
    }

    /// Whether the handshake is confirmed ([RFC 9001 §4.1.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1.2)).
    pub fn is_handshake_confirmed(&self) -> bool {
        self.crypto.is_confirmed()
    }

    /// Why the connection is closing, draining or closed.
    pub fn error(&self) -> Option<&ConnectionError> {
        self.error.as_ref()
    }

    /// The TLS session: once the handshake is complete, its negotiated protocol and the peer's certificates.
    pub fn session(&self) -> &S {
        self.crypto.session()
    }

    /// The peer's transport parameters, once its handshake has carried them and they passed their checks.
    pub fn peer_parameters(&self) -> Option<&TransportParameters> {
        self.peer_parameters.as_ref()
    }

    /// This endpoint's connection identifier, which the peer's packets carry.
    pub fn local_id(&self) -> &ConnectionId {
        &self.local_id
    }

    /// Closes the connection as the application, with `error_code` and `reason`, unless it is already closing, draining or closed. Before the handshake is confirmed, the peer may lack 1-RTT keys, so Initial and Handshake packets carry it as a transport close with `APPLICATION_ERROR`, without the reason ([RFC 9000 §10.2.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2.3)). The CONNECTION_CLOSE frames go out when the caller next calls [`send`](Self::send), as it does after this.
    pub fn close(&mut self, error_code: VarInt, reason: &[u8], time: Duration) {
        if matches!(self.phase, Phase::Open) {
            self.close_locally(
                Close {
                    error_code: error_code.value(),
                    frame_type: None,
                    reason: reason.to_vec(),
                },
                time,
            );
        }
    }

    /// Sends a PING frame in the next 1-RTT packet, which the peer acknowledges, as an endpoint does to keep a connection open within its idle timeout ([§10.1.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.1.2)). It goes out when the caller next calls [`send`](Self::send) once there are 1-RTT keys, as it does after this.
    pub fn ping(&mut self) {
        self.ping_pending = true;
    }

    /// The next stream with something new to read since it was last given: data, its end, or its reset. A stream is given once for whatever arrived until then, however much of it a read takes.
    pub fn readable(&mut self) -> Option<StreamId> {
        self.streams.readable()
    }

    /// Reads up to `size_limit` bytes of `stream` into `output`, moving the windows of the datagrams that carried them without a copy. Once less than half of the stream's window, or of the connection's, is left, the peer is given more in the next 1-RTT packet: the caller calls [`send`](Self::send) after.
    ///
    /// # Errors
    ///
    /// [`ReadError::Reset`] once the peer has reset the stream, and [`ReadError::Unknown`] for a stream that the peer has not opened, or that this endpoint opens.
    pub fn read(
        &mut self,
        stream: StreamId,
        output: &mut BufferList,
        size_limit: usize,
    ) -> Result<Read, ReadError> {
        self.streams.read(stream, output, size_limit)
    }

    /// Takes a datagram from the peer, opening its packets in place. The data of its STREAM frames is kept as windows of it, or copied when small ([`stream`](crate::stream)).
    pub fn receive(&mut self, mut datagram: OwnedBuffer, time: Duration) {
        let Some((located, opened)) = self.receive_packets(datagram.data_mut(), time) else {
            return;
        };
        let datagram = datagram.share();
        let plaintext = &datagram[opened.plaintext.0..opened.plaintext.1];
        if let Err(stop) = self.process_packet(&located, &opened, plaintext, Some(&datagram), time)
        {
            self.stop(stop, time);
        }
    }

    /// Takes the datagram a server's connection was accepted from, as [`receive`](Self::receive) does.
    pub(crate) fn receive_first(&mut self, datagram: &mut [u8], time: Duration) {
        if self.receive_packets(datagram, time).is_some() {
            unreachable!(
                "a server opens no 1-RTT packet until its handshake is confirmed, by the client's Finished, after the client's first datagram"
            );
        }
    }

    /// Processes the datagram's packets but a 1-RTT packet, which is its last, since its header has no length: that one is opened in place and returned, for the caller to process from the datagram shared.
    fn receive_packets(
        &mut self,
        datagram: &mut [u8],
        time: Duration,
    ) -> Option<(Located, OpenedPacket)> {
        self.check_idle(time);
        let size = datagram.len();
        self.received_size = self.received_size.saturating_add(size as u64);
        match &mut self.phase {
            Phase::Open => {}
            Phase::Closing { received_count, .. } => {
                *received_count += 1;
                if received_count.is_power_of_two() {
                    self.close_pending = true;
                }
                return None;
            }
            Phase::Draining { .. } | Phase::Closed => return None,
        }
        if self.role == Role::Client
            && let Ok(Header::Long(header)) = Header::parse(datagram, |_| None)
            && header.version() == Version::NEGOTIATION
        {
            self.receive_version_negotiation(header);
            return None;
        }
        let mut start = 0;
        while start < size {
            let located = self.locate(&datagram[start..], size)?;
            let end = start + located.size;
            if !located.drop {
                let opened = match self.open_packet(&located, &mut datagram[start..end]) {
                    Ok(Some(opened)) => opened,
                    Ok(None) => {
                        start = end;
                        continue;
                    }
                    Err(stop) => {
                        self.stop(stop, time);
                        return None;
                    }
                };
                let (from, to) = (start + opened.plaintext.0, start + opened.plaintext.1);
                let opened = OpenedPacket {
                    plaintext: (from, to),
                    ..opened
                };
                if located.level == Level::OneRtt {
                    return Some((located, opened));
                }
                if let Err(stop) =
                    self.process_packet(&located, &opened, &datagram[from..to], None, time)
                {
                    self.stop(stop, time);
                    return None;
                }
            }
            start = end;
        }
        None
    }

    /// Takes a Version Negotiation packet a client received, which ends the connection attempt unless it lists the client's version, or the client has processed another packet from the server, a Retry or an Initial, or it does not answer the client's first Initial packets: its destination identifier is the client's source, and its source identifier the client's original destination ([RFC 9000 §6.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-6.2), [§17.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.1)).
    fn receive_version_negotiation(&mut self, header: LongHeader<'_>) {
        if self.server_heard || self.retry_source.is_some() {
            return;
        }
        let Ok(negotiation) = VersionNegotiation::parse(header) else {
            return;
        };
        if negotiation.destination() != &*self.local_id
            || negotiation.source() != &*self.original_destination
            || negotiation
                .versions()
                .any(|version| version == self.version)
        {
            return;
        }
        self.phase = Phase::Closed;
        self.error = Some(ConnectionError::VersionNegotiation);
    }

    /// Takes a client's datagram that starts with a Retry packet, which it accepts if `connector`, the one the connection started with, verifies its integrity tag, and the connection has accepted no Retry and heard nothing else from the server ([RFC 9000 §17.2.5.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.5.2)). It then sends its Initial packets to the Retry's source identifier with the Retry's token and new Initial keys, sending its handshake data again from the start, and goes on numbering its packets. Returns whether it accepted the Retry.
    ///
    /// # Errors
    ///
    /// The connector's error if it computes no Retry tags or no Initial keys.
    pub fn receive_retry<C: QuicConnect<Session = S>>(
        &mut self,
        connector: &C,
        datagram: &[u8],
    ) -> io::Result<bool> {
        if self.role != Role::Client
            || self.server_heard
            || self.retry_source.is_some()
            || !matches!(self.phase, Phase::Open)
        {
            return Ok(false);
        }
        let Ok(Header::Long(header)) = Header::parse(datagram, |_| None) else {
            return Ok(false);
        };
        if header.destination() != &*self.local_id {
            return Ok(false);
        }
        let Ok(packet) = LongPacket::parse(header) else {
            return Ok(false);
        };
        let source = ConnectionId::new(header.source())
            .expect("LongPacket::parse refuses identifiers longer than 20 bytes");
        if packet.packet_type() != LongPacketType::Retry
            || !retry::verify(connector, self.version, &self.original_destination, &packet)?
        {
            return Ok(false);
        }
        let tls = tls_version(self.version).expect("a connection's version is 1 or 2");
        self.crypto
            .replace_initial_keys(connector.initial_keys(tls, &source)?);
        self.remote_id = source;
        self.retry_source = Some(source);
        self.token = packet.token().to_vec();
        self.spaces[index(Level::Initial)].crypto_sent = 0;
        Ok(true)
    }

    /// Finds the packet at the start of `packet`, in a datagram of `datagram_size` bytes, or `None` if the rest of the datagram cannot be read as packets of this connection.
    fn locate(&self, packet: &[u8], datagram_size: usize) -> Option<Located> {
        let header = Header::parse(packet, |_| Some(self.local_id.len())).ok()?;
        let header = match header {
            Header::Short(short) => {
                let drop =
                    short.destination() != &*self.local_id || !self.fixed_bit(short.first_octet());
                return Some(Located {
                    level: Level::OneRtt,
                    packet_number_offset: short.header_size(),
                    size: packet.len(),
                    source: None,
                    drop,
                });
            }
            Header::Long(long) => long,
        };
        // Packets of other versions, among them Version Negotiation, are another layer's.
        if header.version() != self.version {
            return None;
        }
        let parsed = LongPacket::parse(header).ok()?;
        let size = parsed.packet().len();
        let level = match parsed.packet_type() {
            LongPacketType::Initial => Level::Initial,
            LongPacketType::Handshake => Level::Handshake,
            // 0-RTT is not offered, and Retry packets go to `receive_retry`.
            LongPacketType::ZeroRtt | LongPacketType::Retry => {
                return Some(Located {
                    level: Level::Initial,
                    packet_number_offset: 0,
                    size,
                    source: None,
                    drop: true,
                });
            }
        };
        let source = ConnectionId::new(header.source())
            .expect("LongPacket::parse refuses identifiers longer than 20 bytes");
        let destination = header.destination();
        let to_this = destination == &*self.local_id
            || (self.role == Role::Server
                && level == Level::Initial
                && destination == &*self.initial_destination);
        // A client takes the server's identifier from the first packet it processes, an Initial packet since none other opens before it, and then drops packets from any other (§7.2); a server, from the client's first.
        let from_peer =
            (self.role == Role::Client && !self.server_heard) || source == self.remote_id;
        let drop = !to_this
            || !from_peer
            || !(parsed.has_fixed_bit() || self.local_parameters.grease_quic_bit)
            // A server's Initial packets carry no token (§17.2.2), and a client pads each datagram carrying one (§14.1).
            || (level == Level::Initial
                && match self.role {
                    Role::Client => !parsed.token().is_empty(),
                    Role::Server => datagram_size < DATAGRAM_SIZE,
                });
        Some(Located {
            level,
            packet_number_offset: parsed.packet_number_offset(),
            size,
            source: Some(source),
            drop,
        })
    }

    /// Whether a short header's first octet has the fixed bit, unless this endpoint accepts it clear.
    fn fixed_bit(&self, first_octet: u8) -> bool {
        first_octet & 0x40 != 0 || self.local_parameters.grease_quic_bit
    }

    /// Opens a packet that `located` found, in place, returning where its frames lie in it, or `None` if it does not open.
    fn open_packet(
        &mut self,
        located: &Located,
        packet: &mut [u8],
    ) -> Result<Option<OpenedPacket>, Stop> {
        let level = located.level;
        let largest = self.spaces[index(level)].received.largest();
        let start = packet.as_ptr() as usize;
        let opened = match self
            .crypto
            .open(level, largest, located.packet_number_offset, packet)
        {
            Ok(opened) => opened,
            Err(OpenError::Close(code)) => return Err(code.into()),
            Err(_) => return Ok(None),
        };
        let from = opened.plaintext.as_ptr() as usize - start;
        Ok(Some(OpenedPacket {
            first_octet: opened.header.first_octet(),
            packet_number: opened.header.packet_number(),
            key_phase_started: opened.key_phase_started,
            plaintext: (from, from + opened.plaintext.len()),
        }))
    }

    /// Processes a packet that `located` found and that opened, whose frames are `plaintext`, within `datagram` if it is shared: a 1-RTT packet's.
    fn process_packet(
        &mut self,
        located: &Located,
        opened: &OpenedPacket,
        plaintext: &[u8],
        datagram: Option<&SharedBuffer>,
        time: Duration,
    ) -> Result<(), Stop> {
        let level = located.level;
        let space = index(level);
        // Reserved bits are zero once the protection is removed (§17.2, §17.3.1).
        let reserved = if level == Level::OneRtt { 0x18 } else { 0x0c };
        if opened.first_octet & reserved != 0 {
            return Err(TransportErrorCode::PROTOCOL_VIOLATION.into());
        }
        if opened.key_phase_started {
            self.previous_keys_until = Some(time + 3 * self.probe_timeout());
        }
        if level == Level::Handshake && self.role == Role::Server {
            // A Handshake packet that opens validates the client's address (§8.1).
            self.address_validated = true;
            self.release_discarded();
        }
        let number = opened.packet_number;
        if self.spaces[space].received.is_duplicate(number) {
            return Ok(());
        }
        if self.role == Role::Client && !self.server_heard {
            self.server_heard = true;
            self.remote_id = located
                .source
                .expect("a long header's identifiers are checked when it is found");
        }
        let kind = match level {
            Level::Initial => PacketKind::Initial,
            Level::Handshake => PacketKind::Handshake,
            Level::OneRtt => PacketKind::OneRtt,
        };
        let mut ack_eliciting = false;
        let mut crypto = false;
        let mut empty = true;
        let mut frames = Frames::new(plaintext);
        loop {
            // The type as it was sent, for the CONNECTION_CLOSE an error sends (§19.19).
            let remaining = frames.remaining();
            let frame_type = || VarInt::decode(remaining).map_or(0, |(value, _)| value.value());
            let Some(frame) = frames.next() else {
                break;
            };
            let frame = frame.map_err(|error| Stop::Error {
                code: error.code(),
                frame_type: frame_type(),
            })?;
            empty = false;
            if !frame.is_allowed_in(kind) {
                return Err(Stop::Error {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame_type: frame_type(),
                });
            }
            ack_eliciting |= frame.is_ack_eliciting();
            crypto |= matches!(frame, Frame::Crypto { .. });
            let taken = match frame {
                Frame::Stream(stream) => {
                    let datagram = datagram.expect("STREAM frames come only in 1-RTT packets, since 0-RTT is not offered, whose datagrams are shared");
                    match self.streams.receive_stream(&stream, datagram) {
                        Ok(()) => Ok(()),
                        Err(Refused::Close(code)) => Err(Stop::from(code)),
                        // Its data would need more pieces than the connection keeps: the peer sends it again (§21.7).
                        Err(Refused::Drop) => return Ok(()),
                    }
                }
                frame => self.receive_frame(level, frame),
            };
            taken.map_err(|stop| match stop {
                Stop::Error { code, .. } => Stop::Error {
                    code,
                    frame_type: frame_type(),
                },
                drain => drain,
            })?;
        }
        // A packet without frames is not valid (§12.4).
        if empty {
            return Err(TransportErrorCode::PROTOCOL_VIOLATION.into());
        }
        self.spaces[space]
            .received
            .insert(number, ack_eliciting, time);
        self.idle_start = time;
        self.idle_restart_on_send = true;
        // Only handshake data read gives the session something to write, or the peer's parameters.
        if crypto {
            self.write_handshake()?;
            self.check_peer_parameters()?;
        }
        Ok(())
    }

    /// Processes a frame of a packet at `level`, which may carry it; the caller sets the frame type of an error.
    fn receive_frame(&mut self, level: Level, frame: Frame<'_>) -> Result<(), Stop> {
        let error = Stop::from;
        match frame {
            Frame::Padding { .. }
            | Frame::Ping
            | Frame::MaxData { .. }
            | Frame::DataBlocked { .. }
            | Frame::MaxStreams { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::PathResponse { .. } => {}
            Frame::Ack(ack) => {
                let space = &mut self.spaces[index(level)];
                // An acknowledgment of a packet never sent (§13.1).
                if ack.largest() >= space.next {
                    return Err(error(TransportErrorCode::PROTOCOL_VIOLATION));
                }
                let largest = PacketNumber::new(ack.largest()).expect("below a packet number sent");
                space.largest_acknowledged = space.largest_acknowledged.max(Some(largest));
                if level == Level::OneRtt {
                    self.crypto.on_acknowledged(largest);
                }
            }
            Frame::Crypto { offset, data } => {
                let confirmed = self.crypto.is_confirmed();
                self.crypto
                    .receive_crypto(level, offset, data)
                    .map_err(error)?;
                // A server's handshake confirms itself when it completes, and it then sends HANDSHAKE_DONE (RFC 9001 §4.1.2).
                if !confirmed && self.crypto.is_confirmed() {
                    self.handshake_done_pending = true;
                    self.release_discarded();
                }
            }
            // Only a server sends NEW_TOKEN and HANDSHAKE_DONE (§19.7, §19.20).
            Frame::NewToken { .. } if self.role == Role::Server => {
                return Err(error(TransportErrorCode::PROTOCOL_VIOLATION));
            }
            Frame::NewToken { .. } => {}
            Frame::HandshakeDone if self.role == Role::Server => {
                return Err(error(TransportErrorCode::PROTOCOL_VIOLATION));
            }
            Frame::HandshakeDone => {
                self.crypto.confirm_handshake();
                self.release_discarded();
            }
            Frame::Stream(_) => unreachable!("the packet's loop takes STREAM frames"),
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => self
                .streams
                .receive_reset(StreamId::of_frame(stream_id), error_code, final_size)
                .map_err(error)?,
            Frame::StreamDataBlocked { stream_id, .. } => self
                .streams
                .receive_data_blocked(StreamId::of_frame(stream_id))
                .map_err(error)?,
            Frame::StopSending { stream_id, .. } | Frame::MaxStreamData { stream_id, .. } => self
                .streams
                .receive_for_sending(StreamId::of_frame(stream_id))
                .map_err(error)?,
            // A peer whose identifier is empty may not issue more (§19.15).
            Frame::NewConnectionId { .. } if self.remote_id.is_empty() => {
                return Err(error(TransportErrorCode::PROTOCOL_VIOLATION));
            }
            Frame::NewConnectionId { .. } => {}
            // This endpoint has issued only the identifier the packet carries, which may not be retired with it (§19.16).
            Frame::RetireConnectionId { .. } => {
                return Err(error(TransportErrorCode::PROTOCOL_VIOLATION));
            }
            Frame::PathChallenge { data } => self.path_response = Some(data),
            Frame::ConnectionClose(close) => {
                return Err(Stop::Drain(Close {
                    error_code: close.error_code,
                    frame_type: close.frame_type,
                    reason: close.reason.to_vec(),
                }));
            }
            // DATAGRAM frames were not advertised (RFC 9221 §3).
            Frame::Datagram { .. } => return Err(error(TransportErrorCode::PROTOCOL_VIOLATION)),
        }
        Ok(())
    }

    /// Takes the handshake data the session has to send, into the buffer of the level it belongs to, until it has none.
    fn write_handshake(&mut self) -> Result<(), TransportErrorCode> {
        loop {
            let level = self.crypto.write_level();
            let output = &mut self.spaces[index(level)].crypto;
            if self.crypto.write_handshake(output)?.is_none() {
                return Ok(());
            }
        }
    }

    /// Reads and checks the peer's transport parameters, once the session has them (§7.3, §7.4).
    fn check_peer_parameters(&mut self) -> Result<(), TransportErrorCode> {
        if self.peer_parameters.is_some() {
            return Ok(());
        }
        let Some(encoded) = self.crypto.session().peer_transport_parameters() else {
            return Ok(());
        };
        let parameters = match self.role {
            Role::Client => {
                let parameters = TransportParameters::parse(encoded, Role::Server)
                    .map_err(|error| error.code())?;
                parameters.check_server_connection_ids(
                    &self.remote_id,
                    &self.original_destination,
                    self.retry_source.as_deref(),
                )?;
                parameters
            }
            Role::Server => {
                let parameters = TransportParameters::parse(encoded, Role::Client)
                    .map_err(|error| error.code())?;
                parameters.check_client_connection_ids(&self.remote_id)?;
                parameters
            }
        };
        self.peer_parameters = Some(parameters);
        Ok(())
    }

    /// Frees the handshake data of levels whose keys are discarded; a level has none before its keys arrive.
    fn release_discarded(&mut self) {
        for level in [Level::Initial, Level::Handshake] {
            if !self.crypto.has_keys(level) {
                self.spaces[index(level)].crypto = Vec::new();
            }
        }
    }

    /// Stops processing what was received, closing or draining.
    fn stop(&mut self, stop: Stop, time: Duration) {
        match stop {
            Stop::Error { code, frame_type } => self.close_locally(
                Close {
                    error_code: code.0,
                    frame_type: Some(frame_type),
                    reason: Vec::new(),
                },
                time,
            ),
            Stop::Drain(close) => {
                self.error = Some(ConnectionError::Remote(close));
                self.phase = Phase::Draining {
                    until: time + 3 * self.probe_timeout(),
                };
            }
        }
    }

    /// Enters the closing state, sending `close`.
    fn close_locally(&mut self, close: Close, time: Duration) {
        self.error = Some(ConnectionError::Local(close.clone()));
        self.phase = Phase::Closing {
            close,
            until: time + 3 * self.probe_timeout(),
            received_count: 0,
        };
        self.close_pending = true;
    }

    /// The probe timeout: RFC 9002's before any round trip is measured, with the peer's `max_ack_delay` once the handshake is confirmed (§6.2.1).
    fn probe_timeout(&self) -> Duration {
        let max_ack_delay = match &self.peer_parameters {
            Some(parameters) if self.crypto.is_confirmed() => parameters.max_ack_delay,
            _ => 0,
        };
        PROBE_TIMEOUT + Duration::from_millis(max_ack_delay)
    }

    /// When the idle timeout ends: the smaller of the two endpoints' that is not zero, and at least three probe timeouts, from the last packet processed or the first ack-eliciting packet sent after it (§10.1); `None` if neither has one. Until the handshake is confirmed, it is at most [`HANDSHAKE_IDLE_TIMEOUT_LIMIT`], even without one.
    fn idle_deadline(&self) -> Option<Duration> {
        let local = self.local_parameters.max_idle_timeout;
        let peer = self
            .peer_parameters
            .as_ref()
            .map_or(0, |parameters| parameters.max_idle_timeout);
        let timeout = match (local, peer) {
            (0, 0) => None,
            (0, timeout) | (timeout, 0) => Some(timeout),
            (local, peer) => Some(local.min(peer)),
        }
        .map(|timeout| Duration::from_millis(timeout).max(3 * self.probe_timeout()));
        let timeout = if self.crypto.is_confirmed() {
            timeout?
        } else {
            timeout.map_or(HANDSHAKE_IDLE_TIMEOUT_LIMIT, |timeout| {
                timeout.min(HANDSHAKE_IDLE_TIMEOUT_LIMIT)
            })
        };
        Some(self.idle_start.saturating_add(timeout))
    }

    /// Closes the connection silently if its idle timeout has ended.
    fn check_idle(&mut self, time: Duration) {
        if matches!(self.phase, Phase::Open)
            && self
                .idle_deadline()
                .is_some_and(|deadline| time >= deadline)
        {
            self.phase = Phase::Closed;
            self.error = Some(ConnectionError::IdleTimeout);
        }
    }

    /// The `max_ack_delay` of ACK frames at `level`: none for Initial and Handshake packets, which are acknowledged at once, and this endpoint's own for 1-RTT packets (§13.2.1).
    fn max_ack_delay(&self, level: Level) -> Duration {
        match level {
            Level::OneRtt => Duration::from_millis(self.local_parameters.max_ack_delay),
            _ => Duration::ZERO,
        }
    }

    /// Whether a server may not send a full datagram before it validates the client's address.
    fn is_amplification_limited(&self) -> bool {
        self.amplification_allowance() < DATAGRAM_SIZE as u64
    }

    /// How many more bytes a server may send before it validates the client's address: three times what it received, less what it sent (§8.1).
    fn amplification_allowance(&self) -> u64 {
        if self.address_validated {
            u64::MAX
        } else {
            self.received_size
                .saturating_mul(3)
                .saturating_sub(self.sent_size)
        }
    }

    /// When to call [`on_deadline`](Self::on_deadline) and then [`send`](Self::send): the earliest ACK frame due, the idle timeout, the end of the closing or draining state, or discarding the previous key phase's keys; `None` once closed. An ACK frame that an amplification limit holds back sets no deadline: receiving more lifts the limit.
    pub fn deadline(&self) -> Option<Duration> {
        match self.phase {
            Phase::Open => {}
            Phase::Closing { until, .. } | Phase::Draining { until } => return Some(until),
            Phase::Closed => return None,
        }
        let mut deadline = self.idle_deadline();
        let mut earliest = |time: Option<Duration>| {
            if let Some(time) = time {
                deadline = Some(deadline.map_or(time, |deadline| deadline.min(time)));
            }
        };
        earliest(self.previous_keys_until);
        if !self.is_amplification_limited() {
            for level in LEVELS {
                if self.crypto.has_keys(level) {
                    earliest(
                        self.spaces[index(level)]
                            .received
                            .ack_deadline(self.max_ack_delay(level)),
                    );
                }
            }
        }
        deadline
    }

    /// Takes the passing of time: closes the connection when its idle timeout or its closing or draining state ends, and discards the previous key phase's keys when it is time.
    pub fn on_deadline(&mut self, time: Duration) {
        self.check_idle(time);
        if let Phase::Closing { until, .. } | Phase::Draining { until } = self.phase
            && time >= until
        {
            self.phase = Phase::Closed;
        }
        if self.previous_keys_until.is_some_and(|until| time >= until) {
            self.crypto.discard_previous_keys();
            self.previous_keys_until = None;
        }
    }

    /// Writes the next datagram to send at the start of `output`, which holds at least [`DATAGRAM_SIZE`] bytes, returning its size, or `None` if there is nothing to send now.
    pub fn send(&mut self, output: &mut [u8], time: Duration) -> Option<usize> {
        self.check_idle(time);
        let closing = match &self.phase {
            Phase::Open => false,
            Phase::Closing { .. } if self.close_pending => true,
            _ => return None,
        };
        let output = output.get_mut(..DATAGRAM_SIZE)?;
        let limit = self.amplification_allowance().min(DATAGRAM_SIZE as u64) as usize;
        let mut packets: [Option<Built>; 3] = [None; 3];
        let mut end = 0;
        for level in LEVELS {
            if !self.crypto.has_keys(level) {
                continue;
            }
            match self.build(level, output, end, limit, closing, time) {
                Some(built) => {
                    end = built.payload_end + TAG_SIZE;
                    packets[index(level)] = Some(built);
                }
                // A level that fits no packet at the start of a whole datagram never will, as with too long a token or no packet numbers left: its acknowledgment stops being due, so that its deadline does not stay passed.
                None if end == 0
                    && limit == DATAGRAM_SIZE
                    && self.is_ack_due(level, closing, time) =>
                {
                    self.spaces[index(level)].received.clear_due();
                }
                None => {}
            }
        }
        // The last packet carries the padding a datagram with an Initial packet needs, or with a PATH_RESPONSE frame unless the amplification limit forbids it (§8.2.2).
        let padded = packets[index(Level::Initial)]
            .is_some_and(|initial| self.role == Role::Client || initial.ack_eliciting)
            || (limit == DATAGRAM_SIZE
                && packets[index(Level::OneRtt)].is_some_and(|one_rtt| one_rtt.path_response));
        let last = packets.iter_mut().flatten().last()?;
        if padded {
            output[last.payload_end..DATAGRAM_SIZE - TAG_SIZE].fill(0);
            last.payload_end = DATAGRAM_SIZE - TAG_SIZE;
            end = DATAGRAM_SIZE;
        }
        for built in packets.iter().flatten() {
            let packet = &mut output[built.start..built.payload_end + TAG_SIZE];
            if let Some(layout) = built.layout {
                layout
                    .set_length(packet, packet.len() - built.packet_number_offset)
                    .expect("a packet is padded to the sample size and fits a datagram");
            }
            if self
                .crypto
                .seal(
                    built.level,
                    built.packet_number,
                    built.packet_number_offset,
                    packet,
                )
                .is_err()
            {
                // The key may seal no more packets, or the provider refused: the connection stops, sending nothing (RFC 9001 §6.6).
                self.phase = Phase::Closed;
                self.error = Some(ConnectionError::Local(Close {
                    error_code: TransportErrorCode::AEAD_LIMIT_REACHED.0,
                    frame_type: Some(0),
                    reason: Vec::new(),
                }));
                return None;
            }
        }
        for built in packets.iter().flatten() {
            let space = &mut self.spaces[index(built.level)];
            space.next += 1;
            if let Some(encoding) = built.ack {
                // An ACK frame, the first in its packet, that starts a whole datagram is as large as any at this level can be.
                if built.start > 0 || limit < DATAGRAM_SIZE {
                    space.received.on_ack_sent(encoding);
                } else {
                    space.received.clear_due();
                }
            }
            if let Some(crypto_end) = built.crypto_end {
                space.crypto_sent = crypto_end;
            }
            self.handshake_done_pending &= !built.handshake_done;
            self.ping_pending &= !built.ping;
            if built.path_response {
                self.path_response = None;
            }
            if built.data_limit || built.stream_limit_count != 0 {
                self.streams
                    .on_credit_sent(built.data_limit, built.stream_limit_count);
            }
            if built.ack_eliciting && self.idle_restart_on_send {
                self.idle_start = time;
                self.idle_restart_on_send = false;
            }
        }
        if closing {
            self.close_pending = false;
        }
        self.sent_size = self.sent_size.saturating_add(end as u64);
        // A client's first Handshake packet discarded its Initial keys.
        if packets[index(Level::Handshake)].is_some() {
            self.release_discarded();
        }
        Some(end)
    }

    /// Whether an ACK frame is due at `level` by `time`; none is while closing.
    fn is_ack_due(&self, level: Level, closing: bool, time: Duration) -> bool {
        !closing
            && self.spaces[index(level)]
                .received
                .ack_deadline(self.max_ack_delay(level))
                .is_some_and(|deadline| deadline <= time)
    }

    /// Writes into `output` from `start` a packet at `level` with what that level has to send, ending by `limit`, or returns `None`, committing nothing, if it has nothing to send or it does not fit.
    fn build(
        &mut self,
        level: Level,
        output: &mut [u8],
        start: usize,
        limit: usize,
        closing: bool,
        time: Duration,
    ) -> Option<Built> {
        let space = &self.spaces[index(level)];
        let ack_due = self.is_ack_due(level, closing, time);
        // A server sends ack-eliciting Initial packets only in a datagram it may pad.
        let crypto_pending = !closing
            && space.crypto_sent < space.crypto.len()
            && !(level == Level::Initial && limit < DATAGRAM_SIZE);
        let one_rtt = !closing && level == Level::OneRtt;
        let handshake_done = one_rtt && self.handshake_done_pending;
        let path_response = one_rtt && self.path_response.is_some();
        let ping = one_rtt && self.ping_pending;
        let credit = one_rtt && self.streams.has_credit_to_send();
        let eliciting = crypto_pending || handshake_done || path_response || ping || credit;
        if !(closing || ack_due || eliciting) {
            return None;
        }
        let packet_number = PacketNumber::new(space.next)?;
        let packet_number_size = packet_number.encoded_size(space.largest_acknowledged);
        let (layout, header_size) = if level == Level::OneRtt {
            let fields = ShortHeaderFields {
                destination: &self.remote_id,
                spin: false,
                key_phase: false,
                packet_number_size,
                fixed_bit: true,
            };
            (None, fields.encode(&mut output[start..limit])?)
        } else {
            let fields = LongHeaderFields {
                version: self.version,
                packet_type: if level == Level::Initial {
                    LongPacketType::Initial
                } else {
                    LongPacketType::Handshake
                },
                destination: &self.remote_id,
                source: &self.local_id,
                token: if level == Level::Initial {
                    &self.token
                } else {
                    &[]
                },
                packet_number_size,
                fixed_bit: true,
            };
            let layout = fields.encode(&mut output[start..limit])?;
            (Some(layout), layout.packet_number_offset())
        };
        // Header protection samples the 16 bytes from 4 after the packet number's start, so a packet has at least this much from there, its tag included (RFC 9001 §5.4.2). The payload then fits from after the packet number of at most 4 bytes.
        let sampled_end = start + header_size + PROTECTED_SIZE_LOWER_LIMIT;
        if sampled_end > limit {
            return None;
        }
        let payload_start = start + header_size + packet_number_size;
        let payload_limit = limit - TAG_SIZE;
        let mut at = payload_start;
        let mut built = Built {
            level,
            start,
            layout,
            packet_number,
            packet_number_offset: header_size,
            payload_end: 0,
            ack: None,
            crypto_end: None,
            handshake_done: false,
            ping: false,
            path_response: false,
            data_limit: false,
            stream_limit_count: 0,
            ack_eliciting: false,
        };
        if let Phase::Closing { close, .. } = &self.phase {
            at += encode_close(close, level, &mut output[at..payload_limit])?;
        }
        let space = &self.spaces[index(level)];
        if !closing && (ack_due || (eliciting && space.received.has_unacknowledged())) {
            let exponent = if level == Level::OneRtt {
                self.local_parameters.ack_delay_exponent
            } else {
                HANDSHAKE_ACK_DELAY_EXPONENT
            };
            let encoding =
                space
                    .received
                    .encode_ack(&mut output[at..payload_limit], time, exponent);
            if let Some(encoding) = encoding {
                at += encoding.size;
                built.ack = Some(encoding);
            } else if !eliciting {
                return None;
            }
        }
        if crypto_pending && let Some(room) = payload_limit.checked_sub(at) {
            let offset = space.crypto_sent;
            let overhead = 1 + var_int_size(offset as u64) + var_int_size(room as u64);
            if let Some(available) = room.checked_sub(overhead).filter(|&size| size > 0) {
                let size = available.min(space.crypto.len() - offset);
                let frame = Frame::Crypto {
                    offset: offset as u64,
                    data: &space.crypto[offset..offset + size],
                };
                at += frame
                    .encode(&mut output[at..payload_limit])
                    .expect("the frame's size is measured to fit");
                built.crypto_end = Some(offset + size);
                built.ack_eliciting = true;
            }
        }
        if handshake_done
            && let Some(size) = Frame::HandshakeDone.encode(&mut output[at..payload_limit])
        {
            at += size;
            built.handshake_done = true;
            built.ack_eliciting = true;
        }
        if path_response
            && let Some(data) = self.path_response
            && let Some(size) =
                (Frame::PathResponse { data }).encode(&mut output[at..payload_limit])
        {
            at += size;
            built.path_response = true;
            built.ack_eliciting = true;
        }
        if credit {
            if let Some(maximum) = self.streams.data_limit_to_send()
                && let Some(size) =
                    (Frame::MaxData { maximum }).encode(&mut output[at..payload_limit])
            {
                at += size;
                built.data_limit = true;
                built.ack_eliciting = true;
            }
            for (stream, maximum) in self.streams.stream_limits_to_send() {
                if let Some(maximum) = maximum {
                    let frame = Frame::MaxStreamData {
                        stream_id: stream.value(),
                        maximum,
                    };
                    let Some(size) = frame.encode(&mut output[at..payload_limit]) else {
                        break;
                    };
                    at += size;
                    built.ack_eliciting = true;
                }
                built.stream_limit_count += 1;
            }
        }
        // Any other ack-eliciting frame does what a PING frame does.
        if ping
            && !built.ack_eliciting
            && let Some(size) = Frame::Ping.encode(&mut output[at..payload_limit])
        {
            at += size;
            built.ack_eliciting = true;
        }
        built.ping = ping && built.ack_eliciting;
        if at == payload_start {
            return None;
        }
        // PADDING up to the sample's end, within `payload_limit` as checked above.
        let sampled_payload_end = sampled_end - TAG_SIZE;
        if at < sampled_payload_end {
            output[at..sampled_payload_end].fill(0);
            at = sampled_payload_end;
        }
        built.payload_end = at;
        Some(built)
    }
}

/// Writes the CONNECTION_CLOSE frame of `close` for a packet at `level` at the start of `output`, its reason cut to fit, returning its size, or `None` if not even an empty reason fits. Before 1-RTT, an application close is a transport close with `APPLICATION_ERROR` and no reason (RFC 9000 §10.2.3).
fn encode_close(close: &Close, level: Level, output: &mut [u8]) -> Option<usize> {
    let frame = match close.frame_type {
        None if level != Level::OneRtt => ConnectionClose {
            error_code: TransportErrorCode::APPLICATION_ERROR.0,
            frame_type: Some(0),
            reason: &[],
        },
        frame_type => ConnectionClose {
            error_code: close.error_code,
            frame_type,
            reason: &close.reason,
        },
    };
    let empty = Frame::ConnectionClose(ConnectionClose {
        reason: &[],
        ..frame
    })
    .encoded_size();
    // The reason's size takes at most two bytes in a datagram, one more than an empty reason's.
    let room = output.len().checked_sub(empty + 1)?;
    let reason = &frame.reason[..frame.reason.len().min(room)];
    Frame::ConnectionClose(ConnectionClose { reason, ..frame }).encode(output)
}

/// The size of `value`'s shortest variable-length encoding.
fn var_int_size(value: u64) -> usize {
    VarInt::new(value).map_or(VarInt::SIZE_LIMIT, VarInt::size)
}

/// Checks that a server's connections accept `parameters`, as [`Connection::accept`] does: the identifiers it sets refuse nothing, since parameters, of a fixed size, always fit [`PARAMETERS_SIZE_LIMIT`].
pub(crate) fn check_server_parameters(parameters: &TransportParameters) -> io::Result<()> {
    encode_parameters(parameters, &mut [0; PARAMETERS_SIZE_LIMIT]).map(drop)
}

/// Encodes `parameters` into `output`, returning the bytes written.
fn encode_parameters<'o>(
    parameters: &TransportParameters,
    output: &'o mut [u8],
) -> io::Result<&'o [u8]> {
    // DATAGRAM frames and migrating to a preferred address are not yet carried, so neither may be advertised.
    if parameters.max_datagram_frame_size.is_some() || parameters.preferred_address.is_some() {
        return Err(invalid(
            "DATAGRAM frames or a preferred address, which are not yet carried",
        ));
    }
    let size = parameters
        .encode(output)
        .ok_or_else(|| invalid("transport parameters that do not encode"))?;
    Ok(&output[..size])
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// The index of `level`'s packet number space.
fn index(level: Level) -> usize {
    match level {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::OneRtt => 2,
    }
}
