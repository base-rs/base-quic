// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A connection's handshake and packet protection keys ([RFC 9001 §4](https://www.rfc-editor.org/rfc/rfc9001.html#section-4)): the [`tls`](crate::tls) session, the CRYPTO streams that feed it, and the keys of each encryption level from when the handshake yields them until they are discarded.
//!
//! A connection starts [`Crypto`] with its session and Initial keys. It passes the data of each CRYPTO frame it receives to [`receive_crypto`](Crypto::receive_crypto), and sends what [`write_handshake`](Crypto::write_handshake) gives in CRYPTO frames of the level it names. The session yields each level's keys through `write_handshake`, after reading the data they follow from, so a connection writes after each packet whose CRYPTO data it passed on, before it opens the next: otherwise a packet of the next level finds no keys. It protects and removes the protection of every packet through [`seal`](Crypto::seal) and [`open`](Crypto::open), which choose the keys.
//!
//! # Levels
//!
//! Each level's CRYPTO data reaches the session in order. Once the session reads at a later level, a packet of an earlier one may carry only data already received: anything past it, and any data still waiting at a level when the session moves on, closes the connection with `PROTOCOL_VIOLATION` ([RFC 9001 §4.1.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1.3)). The session reads at Handshake once it yields Handshake keys, and at 1-RTT once a client has 1-RTT keys or a server's handshake completes: a server writes 1-RTT data before it has read the client's Finished. 0-RTT is not offered, since the provider's interface gives no 0-RTT keys.
//!
//! # Discarding keys
//!
//! Keys are discarded on the schedule of [RFC 9001 §4.9](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.9). A client discards its Initial keys when it first seals a Handshake packet, so it seals a datagram's Initial packet before its Handshake packet. A server discards them when a Handshake packet first opens. Both discard the Handshake keys when the handshake is confirmed: a server when its handshake completes, a client when the connection calls [`confirm_handshake`](Crypto::confirm_handshake) on receiving `HANDSHAKE_DONE`. Since [`seal`](Crypto::seal), [`open`](Crypto::open) and [`receive_crypto`](Crypto::receive_crypto) discard keys as they go, the connection checks [`has_keys`](Crypto::has_keys) after them to discard a level's recovery state too. After a Retry a client replaces its Initial keys through [`replace_initial_keys`](Crypto::replace_initial_keys) (§5.2), as either endpoint does after a compatible version negotiation.
//!
//! # Key updates
//!
//! 1-RTT packets carry a key phase ([RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)). The keys of the next phase are derived when the phase before them starts, so that a packet whose key phase differs from the current one costs one AEAD, as every other does: a forged packet of either phase costs the same, and timing does not show whether its key phase bit was valid (§6.3, §9.5). A packet of the other phase opens with the previous keys if its packet number is less than every one of the current phase, and with the next keys otherwise, and if those authenticate, the peer has updated its keys and the endpoint updates its own. That authentic update derives the keys of the phase after it as part of processing the packet, which §6.3 permits, though its timing can show when an update happened. An endpoint updates its keys itself, through [`update_keys`](Crypto::update_keys) or when [`seal`](Crypto::seal) has used half of a key's confidentiality limit, once the handshake is confirmed, a packet of the current phase is acknowledged and the previous keys are discarded (§6.1). The connection discards those through [`discard_previous_keys`](Crypto::discard_previous_keys), three probe timeouts after [`Opened::key_phase_started`] (§6.5).
//!
//! Choosing a key compares the packet's key phase and packet number, which whoever sent it knows, and reveals nothing else. Failed packets count toward the integrity limit across all keys of the connection, and sealed 1-RTT packets toward each key's confidentiality limit (§6.6). Initial and Handshake packets do not count toward a confidentiality limit, since a handshake ends long before any AEAD's limit.

use crate::TransportErrorCode;
use crate::protection::{self, UnprotectedHeader};
use crate::tls::{
    DirectionalKeys, KeyChange, Keys, Level, PacketKey, PacketKeys, QuicSession, SessionKeys,
};
use crate::transport_parameters::Role;
use crate::wire::PacketNumber;
use core::mem;
use reassembly::Reassembly;

mod reassembly;
#[cfg(test)]
mod tests;

pub use reassembly::CRYPTO_BUFFER_SIZE_LIMIT;

/// The key phase bit of a short header's first octet.
const KEY_PHASE: u8 = 0x04;

/// Why a packet was not sealed. The packet is then unchanged, except for its key phase bit.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SealError {
    /// The connection has no keys at that level to send with: not yet, or no longer.
    NoKeys,
    /// The 1-RTT key has sealed as many packets as its confidentiality limit allows, and no key update was permitted in time. No packet can be sealed with it, so the connection stops using it and answers only with stateless resets (RFC 9001 §6.6).
    LimitReached,
    /// The packet was too short to protect, needing padding, or the key refused it, as [`protection::seal`] does.
    Invalid,
}

/// Why a packet was not opened. Except for [`Close`](Self::Close), the connection drops the packet and carries on.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OpenError {
    /// The connection has no keys at that level to open with: not yet, which a connection may buffer the packet for, or no longer.
    NoKeys,
    /// The header protection could not be removed: the packet is too short for its sample, or its packet number is past the largest.
    Malformed,
    /// The packet did not authenticate. It counts toward the integrity limit.
    Unauthentic,
    /// The connection must close with this error: `AEAD_LIMIT_REACHED` once more packets have failed than the integrity limit allows, or `KEY_UPDATE_ERROR` when the peer protected a packet with older keys than one with a lower packet number (RFC 9001 §6.4).
    Close(TransportErrorCode),
}

/// A packet that opened.
#[derive(Debug)]
pub struct Opened<'a> {
    /// Its header, without protection: the connection checks the reserved bits of its first octet.
    pub header: UnprotectedHeader,
    /// Its frames.
    pub plaintext: &'a mut [u8],
    /// Whether it is the first packet received in a 1-RTT key phase that a key update started: the connection discards the previous keys three probe timeouts later.
    pub key_phase_started: bool,
}

/// Where the handshake data that [`Crypto::write_handshake`] appended belongs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct HandshakeData {
    /// The level whose CRYPTO frames carry it.
    pub level: Level,
    /// Its offset in that level's CRYPTO stream.
    pub offset: u64,
}

/// The 1-RTT keys and their key phase.
#[derive(Debug)]
struct OneRtt<P, H> {
    local: DirectionalKeys<P, H>,
    remote: DirectionalKeys<P, H>,
    /// The payload keys of the next key phase, derived in advance, or `None` if the provider gives none.
    next: Option<PacketKeys<P>>,
    /// The peer's payload key of the previous key phase, until it is discarded.
    previous: Option<P>,
    /// The current key phase bit.
    phase: bool,
    /// The lowest and highest packet numbers received in the current key phase.
    lowest_current: Option<u64>,
    highest_current: Option<u64>,
    /// The highest packet number received in the previous key phase.
    highest_previous: Option<u64>,
    /// The first packet number sent in the current key phase.
    first_sent: Option<u64>,
    /// Whether a packet sent in the current key phase has been acknowledged.
    acknowledged: bool,
    /// The count of packets the current local key has sealed, and its confidentiality limit, read once rather than for every packet.
    sealed_count: u64,
    sealed_limit: u64,
}

impl<P: PacketKey, H> OneRtt<P, H> {
    fn new(keys: Keys<P, H>, next: Option<PacketKeys<P>>) -> Self {
        let sealed_limit = keys.local.packet.confidentiality_limit();
        Self {
            local: keys.local,
            remote: keys.remote,
            next,
            previous: None,
            phase: false,
            lowest_current: None,
            highest_current: None,
            highest_previous: None,
            first_sent: None,
            acknowledged: false,
            sealed_count: 0,
            sealed_limit,
        }
    }

    /// Updates the keys if that is permitted, as [`Crypto::update_keys`] describes, deriving the keys of the phase after with `next`; returns whether it did.
    fn update(&mut self, confirmed: bool, next: impl FnOnce() -> Option<PacketKeys<P>>) -> bool {
        let permitted =
            confirmed && self.acknowledged && self.previous.is_none() && self.next.is_some();
        if permitted {
            self.rotate(next(), None);
        }
        permitted
    }

    /// Moves to the next key phase, keeping the peer's current key as the previous one, with `next` as the keys of the phase after, and `received` as the packet number received in the new phase, if one was.
    fn rotate(&mut self, next: Option<PacketKeys<P>>, received: Option<u64>) {
        let keys = mem::replace(&mut self.next, next)
            .expect("a key phase starts only once its keys are known");
        self.previous = Some(mem::replace(&mut self.remote.packet, keys.remote));
        self.sealed_limit = keys.local.confidentiality_limit();
        self.local.packet = keys.local;
        self.phase = !self.phase;
        self.highest_previous = self.highest_current;
        self.lowest_current = received;
        self.highest_current = received;
        self.first_sent = None;
        self.acknowledged = false;
        self.sealed_count = 0;
    }
}

/// The handshake and keys of one connection.
pub struct Crypto<S: QuicSession> {
    session: S,
    role: Role,
    initial: Option<SessionKeys<S>>,
    handshake: Option<SessionKeys<S>>,
    one_rtt: Option<OneRtt<S::PacketKey, S::HeaderKey>>,
    /// The CRYPTO streams received at each level.
    streams: [Reassembly; 3],
    /// The level at which the session reads handshake data, the level at which it writes, and the size it has written at each level.
    read_level: Level,
    write_level: Level,
    written: [u64; 3],
    confirmed: bool,
    /// The count of packets that failed to authenticate, across all keys.
    failed_count: u64,
}

impl<S: QuicSession> Crypto<S> {
    /// Starts with a `session` that the `role`'s provider started, and the `initial` keys the provider gave for the connection's first destination connection identifier.
    pub fn new(role: Role, session: S, initial: SessionKeys<S>) -> Self {
        Self {
            session,
            role,
            initial: Some(initial),
            handshake: None,
            one_rtt: None,
            streams: Default::default(),
            read_level: Level::Initial,
            write_level: Level::Initial,
            written: [0; 3],
            confirmed: false,
            failed_count: 0,
        }
    }

    /// The session: its transport parameters, alert and, once the handshake completes, its negotiated protocol and peer certificates.
    #[inline]
    pub fn session(&self) -> &S {
        &self.session
    }

    /// Whether the handshake is confirmed (RFC 9001 §4.1.2).
    #[inline]
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// The level whose CRYPTO stream holds what [`write_handshake`](Self::write_handshake) appends next, so that a connection can pass that level's buffer.
    #[inline]
    pub fn write_level(&self) -> Level {
        self.write_level
    }

    /// Whether the connection has keys at `level`: Initial and Handshake keys from when the handshake yields them until they are discarded, 1-RTT keys from when it yields them on. A connection discards a level's recovery state once its keys are gone.
    #[inline]
    pub fn has_keys(&self, level: Level) -> bool {
        match level {
            Level::Initial => self.initial.is_some(),
            Level::Handshake => self.handshake.is_some(),
            Level::OneRtt => self.one_rtt.is_some(),
        }
    }

    /// Takes the data of a CRYPTO frame received at `level`, at `offset` in that level's stream, passing the session the data that follows what it has read, without a copy if it arrives in order. A server's handshake is confirmed when this completes it.
    ///
    /// # Errors
    ///
    /// The code to close the connection with: `PROTOCOL_VIOLATION` if the frame is of a level before the one the session reads and carries data not received before, or data waits at the Handshake level when a server's handshake completes; `CRYPTO_BUFFER_EXCEEDED` if the frame starts after the next byte the session expects and ends more than [`CRYPTO_BUFFER_SIZE_LIMIT`] bytes past it; the session's alert as a `CRYPTO_ERROR` if its handshake fails, or `PROTOCOL_VIOLATION` if it fails without one.
    pub fn receive_crypto(
        &mut self,
        level: Level,
        offset: u64,
        data: &[u8],
    ) -> Result<(), TransportErrorCode> {
        let stream = &mut self.streams[index(level)];
        if index(level) < index(self.read_level) {
            // Only a retransmission of what was received: nothing waits at an earlier level.
            if !data.is_empty() && offset.saturating_add(data.len() as u64) > stream.delivered() {
                return Err(TransportErrorCode::PROTOCOL_VIOLATION);
            }
            return Ok(());
        }
        let session = &mut self.session;
        stream.receive(offset, data, |data| {
            session.read_handshake(level, data).map_err(|_| {
                session.alert().map_or(
                    TransportErrorCode::PROTOCOL_VIOLATION,
                    TransportErrorCode::crypto,
                )
            })
        })?;
        if self.role == Role::Server && !self.confirmed && !self.session.is_handshaking() {
            self.read_at(Level::OneRtt)?;
            self.confirm_handshake();
        }
        Ok(())
    }

    /// Moves the session to read at `level`, if no data waits at the level it read at.
    fn read_at(&mut self, level: Level) -> Result<(), TransportErrorCode> {
        if self.streams[index(self.read_level)].is_waiting() {
            return Err(TransportErrorCode::PROTOCOL_VIOLATION);
        }
        self.read_level = level;
        Ok(())
    }

    /// Appends to `output` the handshake data the session has to send, at most one level's, and takes the keys of the level it moves to, returning the level and stream offset of what it appended, which may be nothing when only the level changed, or `None` when it had nothing to append and the level stayed. A connection calls it until it returns `None`.
    ///
    /// # Errors
    ///
    /// `PROTOCOL_VIOLATION`, to close the connection with, if the session moves on to read at a later level while data waits at its current one (RFC 9001 §4.1.3).
    pub fn write_handshake(
        &mut self,
        output: &mut Vec<u8>,
    ) -> Result<Option<HandshakeData>, TransportErrorCode> {
        let level = self.write_level;
        let start = output.len();
        let change = self.session.write_handshake(output);
        let size = (output.len() - start) as u64;
        match change {
            Some(KeyChange::Handshake(keys)) => {
                self.read_at(Level::Handshake)?;
                self.handshake = Some(keys);
                self.write_level = Level::Handshake;
            }
            Some(KeyChange::OneRtt(keys)) => {
                if self.role == Role::Client {
                    self.read_at(Level::OneRtt)?;
                }
                self.one_rtt = Some(OneRtt::new(keys, self.session.next_packet_keys()));
                self.write_level = Level::OneRtt;
            }
            None if size == 0 => return Ok(None),
            None => {}
        }
        let offset = self.written[index(level)];
        self.written[index(level)] += size;
        Ok(Some(HandshakeData { level, offset }))
    }

    /// Replaces the Initial keys with those the provider gives for a new destination connection identifier or version, as a client does after a Retry (RFC 9001 §5.2), and either endpoint after a compatible version negotiation (RFC 9368). Keys already discarded stay discarded.
    pub fn replace_initial_keys(&mut self, keys: SessionKeys<S>) {
        if self.initial.is_some() {
            self.initial = Some(keys);
        }
    }

    /// Confirms the handshake, which a client does on receiving `HANDSHAKE_DONE`, discarding the Handshake keys (RFC 9001 §4.9.2) and permitting key updates. A server's handshake confirms itself when it completes.
    pub fn confirm_handshake(&mut self) {
        self.confirmed = true;
        self.handshake = None;
    }

    /// Protects the packet at the start of `packet` with the keys of `level`, as [`protection::seal`] does, setting a 1-RTT packet's key phase bit first. A client's first Handshake packet discards its Initial keys. A 1-RTT packet that reaches half of its key's confidentiality limit updates the keys first, if that is permitted.
    ///
    /// # Errors
    ///
    /// [`SealError`] if the packet is not sealed.
    pub fn seal(
        &mut self,
        level: Level,
        packet_number: PacketNumber,
        packet_number_offset: usize,
        packet: &mut [u8],
    ) -> Result<(), SealError> {
        let keys = match level {
            Level::Initial => &self.initial.as_ref().ok_or(SealError::NoKeys)?.local,
            Level::Handshake => &self.handshake.as_ref().ok_or(SealError::NoKeys)?.local,
            Level::OneRtt => {
                return self.seal_one_rtt(packet_number, packet_number_offset, packet);
            }
        };
        protection::seal(keys, packet_number, packet_number_offset, packet)
            .map_err(|_| SealError::Invalid)?;
        if level == Level::Handshake && self.role == Role::Client {
            self.discard_initial();
        }
        Ok(())
    }

    fn seal_one_rtt(
        &mut self,
        packet_number: PacketNumber,
        packet_number_offset: usize,
        packet: &mut [u8],
    ) -> Result<(), SealError> {
        let one_rtt = self.one_rtt.as_mut().ok_or(SealError::NoKeys)?;
        if one_rtt.sealed_count >= one_rtt.sealed_limit / 2 {
            one_rtt.update(self.confirmed, || self.session.next_packet_keys());
        }
        if one_rtt.sealed_count >= one_rtt.sealed_limit {
            return Err(SealError::LimitReached);
        }
        let first = packet.first_mut().ok_or(SealError::Invalid)?;
        *first = (*first & !KEY_PHASE) | (KEY_PHASE * u8::from(one_rtt.phase));
        protection::seal(&one_rtt.local, packet_number, packet_number_offset, packet)
            .map_err(|_| SealError::Invalid)?;
        one_rtt.sealed_count += 1;
        one_rtt.first_sent.get_or_insert(packet_number.value());
        Ok(())
    }

    /// Removes the protection of the packet that `packet` holds with the keys of `level`, as [`protection::remove_header_protection`] and [`protection::open`] do, recovering its packet number from `largest_received`, the largest the connection has received at that level. A server's first Handshake packet discards its Initial keys. A server opens no 1-RTT packet until its handshake is confirmed (RFC 9001 §5.7).
    ///
    /// # Errors
    ///
    /// [`OpenError`] if the packet does not open.
    pub fn open<'a>(
        &mut self,
        level: Level,
        largest_received: Option<PacketNumber>,
        packet_number_offset: usize,
        packet: &'a mut [u8],
    ) -> Result<Opened<'a>, OpenError> {
        let keys = match level {
            Level::Initial => &self.initial.as_ref().ok_or(OpenError::NoKeys)?.remote,
            Level::Handshake => &self.handshake.as_ref().ok_or(OpenError::NoKeys)?.remote,
            Level::OneRtt => {
                return self.open_one_rtt(largest_received, packet_number_offset, packet);
            }
        };
        let header = protection::remove_header_protection(
            &keys.header,
            largest_received,
            packet_number_offset,
            packet,
        )
        .map_err(|_| OpenError::Malformed)?;
        let Ok(plaintext) = protection::open(&keys.packet, header, packet) else {
            let limit = keys.packet.integrity_limit();
            return Err(self.fail(limit));
        };
        if level == Level::Handshake && self.role == Role::Server {
            self.discard_initial();
        }
        Ok(Opened {
            header,
            plaintext,
            key_phase_started: false,
        })
    }

    fn open_one_rtt<'a>(
        &mut self,
        largest_received: Option<PacketNumber>,
        packet_number_offset: usize,
        packet: &'a mut [u8],
    ) -> Result<Opened<'a>, OpenError> {
        let one_rtt = match &mut self.one_rtt {
            Some(one_rtt) if self.confirmed || self.role == Role::Client => one_rtt,
            _ => return Err(OpenError::NoKeys),
        };
        let header = protection::remove_header_protection(
            &one_rtt.remote.header,
            largest_received,
            packet_number_offset,
            packet,
        )
        .map_err(|_| OpenError::Malformed)?;
        let packet_number = header.packet_number().value();
        let phase = header.first_octet() & KEY_PHASE != 0;
        // Each choice opens with one key, so that every packet costs one AEAD whichever it is (RFC 9001 §6.3). Without next keys, a packet of the other phase opens with the current key, under which it fails.
        let phase = if phase == one_rtt.phase {
            Phase::Current
        } else if one_rtt.previous.is_some()
            && one_rtt
                .lowest_current
                .is_none_or(|lowest| packet_number < lowest)
        {
            Phase::Previous
        } else {
            Phase::Next
        };
        let key = match (phase, &one_rtt.previous, &one_rtt.next) {
            (Phase::Previous, Some(previous), _) => previous,
            (Phase::Next, _, Some(next)) => &next.remote,
            _ => &one_rtt.remote.packet,
        };
        let Ok(plaintext) = protection::open(key, header, packet) else {
            let limit = key.integrity_limit();
            return Err(self.fail(limit));
        };
        let key_update_error = Err(OpenError::Close(TransportErrorCode::KEY_UPDATE_ERROR));
        let key_phase_started = match phase {
            Phase::Current => {
                if one_rtt
                    .highest_previous
                    .is_some_and(|highest| packet_number < highest)
                {
                    return key_update_error;
                }
                let started = one_rtt.lowest_current.is_none() && one_rtt.previous.is_some();
                one_rtt.lowest_current = Some(
                    one_rtt
                        .lowest_current
                        .map_or(packet_number, |lowest| lowest.min(packet_number)),
                );
                one_rtt.highest_current = Some(
                    one_rtt
                        .highest_current
                        .map_or(packet_number, |highest| highest.max(packet_number)),
                );
                started
            }
            Phase::Previous => {
                one_rtt.highest_previous = Some(
                    one_rtt
                        .highest_previous
                        .map_or(packet_number, |highest| highest.max(packet_number)),
                );
                false
            }
            Phase::Next => {
                // The peer updated its keys: it may not have protected a packet with older keys after this one, and the endpoint updates its own (RFC 9001 §6.2).
                if one_rtt.next.is_none()
                    || one_rtt
                        .highest_current
                        .is_some_and(|highest| packet_number < highest)
                {
                    return key_update_error;
                }
                one_rtt.rotate(self.session.next_packet_keys(), Some(packet_number));
                true
            }
        };
        Ok(Opened {
            header,
            plaintext,
            key_phase_started,
        })
    }

    /// Takes the acknowledgment of 1-RTT packets up to `largest_acknowledged`, which permits the next key update once it covers a packet of the current key phase.
    pub fn on_acknowledged(&mut self, largest_acknowledged: PacketNumber) {
        if let Some(one_rtt) = &mut self.one_rtt
            && one_rtt
                .first_sent
                .is_some_and(|first| largest_acknowledged.value() >= first)
        {
            one_rtt.acknowledged = true;
        }
    }

    /// Updates the 1-RTT keys, if that is permitted: the handshake is confirmed, a packet of the current key phase is acknowledged, the previous keys are discarded and the provider gave next keys (RFC 9001 §6.1). Returns whether it did.
    pub fn update_keys(&mut self) -> bool {
        match &mut self.one_rtt {
            Some(one_rtt) => one_rtt.update(self.confirmed, || self.session.next_packet_keys()),
            None => false,
        }
    }

    /// Discards the peer's 1-RTT key of the previous key phase, which a connection does three probe timeouts after [`Opened::key_phase_started`] (RFC 9001 §6.5); a packet of that phase then fails.
    pub fn discard_previous_keys(&mut self) {
        if let Some(one_rtt) = &mut self.one_rtt {
            one_rtt.previous = None;
        }
    }

    /// Discards the Initial keys (RFC 9001 §4.9.1). Their CRYPTO stream holds no memory by then: the session reads at Handshake, and nothing waited at Initial when it moved on.
    fn discard_initial(&mut self) {
        self.initial = None;
    }

    /// Counts a packet that failed to authenticate under a key whose integrity limit is `limit`.
    fn fail(&mut self, limit: u64) -> OpenError {
        self.failed_count += 1;
        if self.failed_count > limit {
            OpenError::Close(TransportErrorCode::AEAD_LIMIT_REACHED)
        } else {
            OpenError::Unauthentic
        }
    }
}

/// The key phase whose key opens a 1-RTT packet.
#[derive(Clone, Copy)]
enum Phase {
    Current,
    Previous,
    Next,
}

#[inline]
fn index(level: Level) -> usize {
    match level {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::OneRtt => 2,
    }
}
