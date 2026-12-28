// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{CRYPTO_BUFFER_SIZE_LIMIT, Crypto, HandshakeData, OpenError, SealError};
use crate::TransportErrorCode;
use crate::protection::{TAG_SIZE, seal};
use crate::tls::{
    CryptoError, DirectionalKeys, HeaderKey, KeyChange, Keys, Level, PacketKey, PacketKeys,
    QuicSession, SAMPLE_SIZE,
};
use crate::transport_parameters::Role;
use crate::wire::PacketNumber;
use base_endpoint::tls::TlsSession;
use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;

mod handshake;

/// A payload key that XORs the payload with its identifier and tags it with a hash of its identifier, the packet number, the header and the ciphertext, so that keys of different identifiers never open each other's packets.
#[derive(Clone, Debug)]
struct Key {
    id: u8,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

fn key(id: u8) -> Key {
    Key {
        id,
        confidentiality_limit: u64::MAX,
        integrity_limit: u64::MAX,
    }
}

impl Key {
    /// A SipHash of the identifier, the packet number, the header and the ciphertext, twice with different prefixes, so that a changed bit cancels out of no sum.
    fn tag(&self, packet_number: u64, header: &[u8], ciphertext: &[u8]) -> [u8; TAG_SIZE] {
        let mut tag = [0; TAG_SIZE];
        for (half, prefix) in tag.as_chunks_mut::<8>().0.iter_mut().zip([0_u8, 1]) {
            let mut hasher = DefaultHasher::new();
            (prefix, self.id, packet_number, header, ciphertext).hash(&mut hasher);
            half.copy_from_slice(&hasher.finish().to_le_bytes());
        }
        tag
    }
}

impl PacketKey for Key {
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<(), CryptoError> {
        let size = payload.len().checked_sub(TAG_SIZE).ok_or(CryptoError)?;
        let (plaintext, tag) = payload.split_at_mut(size);
        plaintext.iter_mut().for_each(|byte| *byte ^= self.id);
        tag.copy_from_slice(&self.tag(packet_number, header, plaintext));
        Ok(())
    }

    fn open_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let size = payload.len().checked_sub(TAG_SIZE).ok_or(CryptoError)?;
        let (ciphertext, tag) = payload.split_at_mut(size);
        if *tag != self.tag(packet_number, header, ciphertext) {
            return Err(CryptoError);
        }
        ciphertext.iter_mut().for_each(|byte| *byte ^= self.id);
        Ok(ciphertext)
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

/// A header key whose mask mixes the sample with its identifier.
#[derive(Clone, Debug)]
struct Mask(u8);

impl HeaderKey for Mask {
    fn mask(&self, sample: &[u8; SAMPLE_SIZE]) -> [u8; 5] {
        let mut mask = [self.0; 5];
        for (index, byte) in sample.iter().enumerate() {
            mask[index % 5] ^= byte.rotate_left(index as u32);
        }
        mask[0] &= 0x1f;
        mask
    }
}

fn keys(local: u8, remote: u8) -> Keys<Key, Mask> {
    Keys {
        local: DirectionalKeys {
            packet: key(local),
            header: Mask(local),
        },
        remote: DirectionalKeys {
            packet: key(remote),
            header: Mask(remote),
        },
    }
}

/// The identifiers of the Initial, Handshake and 1-RTT keys, local then remote.
const INITIAL: (u8, u8) = (1, 2);
const HANDSHAKE: (u8, u8) = (3, 4);
const ONE_RTT: (u8, u8) = (5, 6);

/// The payload keys of key phase `phase`, local then remote: phase 0's are [`ONE_RTT`]'s.
fn phase_ids(phase: u8) -> (u8, u8) {
    if phase == 0 {
        ONE_RTT
    } else {
        (18 + 2 * phase, 19 + 2 * phase)
    }
}

/// What a `write_handshake` call appends, and the change of level it returns.
type Write = (Vec<u8>, Option<KeyChange<Key, Mask>>);

/// A session whose handshake a test scripts.
struct Session {
    /// What each `read_handshake` call received.
    read: Vec<(Level, Vec<u8>)>,
    /// Whether `read_handshake` fails, and the alert it then gives.
    failure: Option<Option<u8>>,
    handshaking: bool,
    /// What each `write_handshake` call appends and returns.
    writes: VecDeque<Write>,
    /// The phase of the next keys `next_packet_keys` gives, or `None` if it gives none.
    next_phase: Option<u8>,
    /// The limits of the 1-RTT payload keys it gives.
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            read: Vec::new(),
            failure: None,
            handshaking: true,
            writes: VecDeque::new(),
            next_phase: Some(1),
            confidentiality_limit: u64::MAX,
            integrity_limit: u64::MAX,
        }
    }
}

impl Session {
    fn limited(&self, id: u8) -> Key {
        Key {
            id,
            confidentiality_limit: self.confidentiality_limit,
            integrity_limit: self.integrity_limit,
        }
    }
}

impl TlsSession for Session {
    fn negotiated_protocol(&self) -> Option<&[u8]> {
        None
    }

    fn peer_certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> + Send {
        std::iter::empty()
    }
}

impl QuicSession for Session {
    type PacketKey = Key;
    type HeaderKey = Mask;

    fn read_handshake(&mut self, level: Level, data: &[u8]) -> io::Result<()> {
        if self.failure.is_some() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.read.push((level, data.to_vec()));
        Ok(())
    }

    fn write_handshake(&mut self, output: &mut Vec<u8>) -> Option<KeyChange<Key, Mask>> {
        let (data, change) = self.writes.pop_front()?;
        output.extend_from_slice(&data);
        change
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    fn alert(&self) -> Option<u8> {
        self.failure.flatten()
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        None
    }

    fn next_packet_keys(&mut self) -> Option<PacketKeys<Key>> {
        let phase = self.next_phase?;
        self.next_phase = Some(phase + 1);
        let (local, remote) = phase_ids(phase);
        Some(PacketKeys {
            local: self.limited(local),
            remote: self.limited(remote),
        })
    }
}

fn number(value: u64) -> PacketNumber {
    PacketNumber::new(value).unwrap()
}

/// A long header's first octet, with a four-byte packet number.
const LONG: u8 = 0xc3;
/// A short header's first octet, with a four-byte packet number and key phase 0.
const SHORT: u8 = 0x43;

const FRAMES: &[u8] = b"frames of a test packet";

/// An unprotected packet: the first octet, a four-byte packet number, `FRAMES` and room for the tag.
fn plain(first: u8) -> Vec<u8> {
    let mut packet = vec![first, 0, 0, 0, 0];
    packet.extend_from_slice(FRAMES);
    packet.resize(packet.len() + TAG_SIZE, 0);
    packet
}

/// A packet the peer protected with payload key `packet` and header key `header`.
fn peer_packet(packet: u8, header: u8, first: u8, packet_number: u64) -> Vec<u8> {
    let mut bytes = plain(first);
    let keys = DirectionalKeys {
        packet: key(packet),
        header: Mask(header),
    };
    seal(&keys, number(packet_number), 1, &mut bytes).unwrap();
    bytes
}

/// A 1-RTT packet the peer protected in key phase `phase`.
fn peer_one_rtt(phase: u8, packet_number: u64) -> Vec<u8> {
    let bit = if phase % 2 == 1 { 0x04 } else { 0 };
    peer_packet(phase_ids(phase).1, ONE_RTT.1, SHORT | bit, packet_number)
}

/// Opens `packet` at `level`, returning its frames.
fn open(
    crypto: &mut Crypto<Session>,
    level: Level,
    mut packet: Vec<u8>,
) -> Result<(Vec<u8>, bool), OpenError> {
    let opened = crypto.open(level, None, 1, &mut packet)?;
    Ok((opened.plaintext.to_vec(), opened.key_phase_started))
}

/// Seals a packet at `level` as `crypto`, and opens it as its peer would with payload key `packet` and header key `header`, returning the first octet unprotected.
fn sealed_by(
    crypto: &mut Crypto<Session>,
    level: Level,
    first: u8,
    packet_number: u64,
    (packet, header): (u8, u8),
) -> Result<u8, SealError> {
    let mut bytes = plain(first);
    crypto.seal(level, number(packet_number), 1, &mut bytes)?;
    let unprotected =
        crate::protection::remove_header_protection(&Mask(header), None, 1, &mut bytes).unwrap();
    assert_eq!(unprotected.packet_number(), number(packet_number));
    let plaintext = crate::protection::open(&key(packet), unprotected, &mut bytes).unwrap();
    assert_eq!(plaintext, FRAMES);
    Ok(unprotected.first_octet())
}

fn new(role: Role, session: Session) -> Crypto<Session> {
    Crypto::new(role, session, keys(INITIAL.0, INITIAL.1))
}

/// A connection with 1-RTT keys, and next keys unless `session` says otherwise.
fn one_rtt(role: Role, mut session: Session) -> Crypto<Session> {
    session.writes.push_back((
        b"client hello".to_vec(),
        Some(KeyChange::Handshake(keys(HANDSHAKE.0, HANDSHAKE.1))),
    ));
    session.writes.push_back((
        b"finished".to_vec(),
        Some(KeyChange::OneRtt(keys(ONE_RTT.0, ONE_RTT.1))),
    ));
    let mut crypto = new(role, session);
    let mut output = Vec::new();
    while crypto.write_handshake(&mut output).unwrap().is_some() {}
    crypto
}

/// A confirmed connection with 1-RTT keys whose packet 0 of key phase 0 the peer acknowledged, so that it may update its keys.
fn confirmed(session: Session) -> Crypto<Session> {
    let mut crypto = one_rtt(Role::Client, session);
    crypto.confirm_handshake();
    sealed_by(&mut crypto, Level::OneRtt, SHORT, 0, (ONE_RTT.0, ONE_RTT.0)).unwrap();
    crypto.on_acknowledged(number(0));
    crypto
}

#[test]
fn initial_packets_seal_and_open_with_the_initial_keys() {
    let mut crypto = new(Role::Client, Session::default());
    assert!(crypto.has_keys(Level::Initial));
    assert!(!crypto.has_keys(Level::Handshake));
    assert!(!crypto.has_keys(Level::OneRtt));
    assert!(!crypto.is_confirmed());
    assert!(crypto.session().read.is_empty());
    assert_eq!(
        sealed_by(&mut crypto, Level::Initial, LONG, 7, (INITIAL.0, INITIAL.0)),
        Ok(LONG)
    );
    let packet = peer_packet(INITIAL.1, INITIAL.1, LONG, 9);
    assert_eq!(
        open(&mut crypto, Level::Initial, packet),
        Ok((FRAMES.to_vec(), false))
    );
    // The client's own key does not open the server's packets.
    let packet = peer_packet(INITIAL.0, INITIAL.1, LONG, 9);
    assert_eq!(
        open(&mut crypto, Level::Initial, packet),
        Err(OpenError::Unauthentic)
    );
    assert_eq!(
        open(&mut crypto, Level::Initial, vec![LONG; 20]),
        Err(OpenError::Malformed)
    );
    let mut short = vec![LONG; 20];
    assert_eq!(
        crypto.seal(Level::Initial, number(0), 1, &mut short),
        Err(SealError::Invalid)
    );
    assert!(crypto.has_keys(Level::Initial));
}

#[test]
fn levels_without_keys_neither_seal_nor_open() {
    let mut crypto = new(Role::Client, Session::default());
    for level in [Level::Handshake, Level::OneRtt] {
        let mut packet = plain(LONG);
        assert_eq!(
            crypto.seal(level, number(0), 1, &mut packet),
            Err(SealError::NoKeys)
        );
        assert_eq!(
            open(&mut crypto, level, plain(LONG)),
            Err(OpenError::NoKeys)
        );
    }
}

#[test]
fn handshake_data_names_its_level_and_offset_and_moves_levels_on_each_key_change() {
    let mut session = Session::default();
    session.writes.extend([
        (b"hello".to_vec(), None),
        (
            b"more".to_vec(),
            Some(KeyChange::Handshake(keys(HANDSHAKE.0, HANDSHAKE.1))),
        ),
        (Vec::new(), None),
        (b"cert".to_vec(), None),
        (
            Vec::new(),
            Some(KeyChange::OneRtt(keys(ONE_RTT.0, ONE_RTT.1))),
        ),
        (b"ticket".to_vec(), None),
    ]);
    let mut crypto = new(Role::Server, session);
    let mut output = Vec::new();
    let mut written = || {
        let mut written = Vec::new();
        while let Some(data) = crypto.write_handshake(&mut output).unwrap() {
            written.push((data, output.len()));
        }
        written
    };
    let at = |level, offset| HandshakeData { level, offset };
    // Nothing appended and no change of level ends a round of writing.
    assert_eq!(
        written(),
        [(at(Level::Initial, 0), 5), (at(Level::Initial, 5), 9)]
    );
    assert_eq!(
        written(),
        [
            (at(Level::Handshake, 0), 13),
            (at(Level::Handshake, 4), 13),
            (at(Level::OneRtt, 0), 19),
        ]
    );
    assert_eq!(written(), []);
    assert!(crypto.has_keys(Level::Handshake));
    assert!(crypto.has_keys(Level::OneRtt));
}

#[test]
fn a_client_discards_its_initial_keys_when_it_first_seals_a_handshake_packet() {
    let mut crypto = one_rtt(Role::Client, Session::default());
    // The server's Handshake packets open without discarding them.
    let packet = peer_packet(HANDSHAKE.1, HANDSHAKE.1, LONG, 0);
    assert!(open(&mut crypto, Level::Handshake, packet).is_ok());
    assert!(crypto.has_keys(Level::Initial));
    let mut short = vec![LONG; 20];
    assert_eq!(
        crypto.seal(Level::Handshake, number(0), 1, &mut short),
        Err(SealError::Invalid)
    );
    assert!(crypto.has_keys(Level::Initial));
    sealed_by(
        &mut crypto,
        Level::Handshake,
        LONG,
        0,
        (HANDSHAKE.0, HANDSHAKE.0),
    )
    .unwrap();
    assert!(!crypto.has_keys(Level::Initial));
    let mut packet = plain(LONG);
    assert_eq!(
        crypto.seal(Level::Initial, number(1), 1, &mut packet),
        Err(SealError::NoKeys)
    );
    let packet = peer_packet(INITIAL.1, INITIAL.1, LONG, 1);
    assert_eq!(
        open(&mut crypto, Level::Initial, packet),
        Err(OpenError::NoKeys)
    );
}

#[test]
fn a_server_discards_its_initial_keys_when_a_handshake_packet_first_opens() {
    let mut crypto = one_rtt(Role::Server, Session::default());
    sealed_by(
        &mut crypto,
        Level::Handshake,
        LONG,
        0,
        (HANDSHAKE.0, HANDSHAKE.0),
    )
    .unwrap();
    assert!(crypto.has_keys(Level::Initial));
    let forged = peer_packet(HANDSHAKE.0, HANDSHAKE.1, LONG, 0);
    assert_eq!(
        open(&mut crypto, Level::Handshake, forged),
        Err(OpenError::Unauthentic)
    );
    assert!(crypto.has_keys(Level::Initial));
    let packet = peer_packet(HANDSHAKE.1, HANDSHAKE.1, LONG, 0);
    assert!(open(&mut crypto, Level::Handshake, packet).is_ok());
    assert!(!crypto.has_keys(Level::Initial));
}

#[test]
fn crypto_data_reaches_the_session_in_order_at_its_level() {
    let mut crypto = new(Role::Client, Session::default());
    assert_eq!(crypto.receive_crypto(Level::Initial, 5, b"world"), Ok(()));
    assert!(crypto.session().read.is_empty());
    assert_eq!(crypto.receive_crypto(Level::Initial, 0, b"hello"), Ok(()));
    assert_eq!(crypto.receive_crypto(Level::Handshake, 0, b"cert"), Ok(()));
    assert_eq!(
        crypto.session().read,
        [
            (Level::Initial, b"hello".to_vec()),
            (Level::Initial, b"world".to_vec()),
            (Level::Handshake, b"cert".to_vec()),
        ]
    );
    // A client's handshake is confirmed by `HANDSHAKE_DONE`, not by completing.
    crypto.session.handshaking = false;
    assert_eq!(crypto.receive_crypto(Level::Handshake, 4, b"done"), Ok(()));
    assert!(!crypto.is_confirmed());
}

#[test]
fn a_failed_handshake_closes_with_its_alert_or_a_protocol_violation() {
    let session = Session {
        failure: Some(Some(40)),
        ..Session::default()
    };
    let mut crypto = new(Role::Server, session);
    assert_eq!(
        crypto.receive_crypto(Level::Initial, 0, b"hello"),
        Err(TransportErrorCode::crypto(40))
    );
    crypto.session.failure = Some(None);
    assert_eq!(
        crypto.receive_crypto(Level::Initial, 0, b"hello"),
        Err(TransportErrorCode::PROTOCOL_VIOLATION)
    );
    assert_eq!(
        crypto.receive_crypto(Level::Initial, CRYPTO_BUFFER_SIZE_LIMIT as u64, b"x"),
        Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED)
    );
}

#[test]
fn a_server_confirms_its_handshake_when_it_completes_and_discards_the_handshake_keys() {
    let mut crypto = one_rtt(Role::Server, Session::default());
    // A server opens no 1-RTT packet before then.
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 0)),
        Err(OpenError::NoKeys)
    );
    assert_eq!(crypto.receive_crypto(Level::Handshake, 0, b"fin"), Ok(()));
    assert!(!crypto.is_confirmed());
    crypto.session.handshaking = false;
    assert_eq!(crypto.receive_crypto(Level::Handshake, 3, b"ished"), Ok(()));
    assert!(crypto.is_confirmed());
    assert!(!crypto.has_keys(Level::Handshake));
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 0)),
        Ok((FRAMES.to_vec(), false))
    );
    // Later CRYPTO data, such as a session ticket, leaves it confirmed.
    assert_eq!(crypto.receive_crypto(Level::OneRtt, 0, b"ticket"), Ok(()));
    assert!(crypto.is_confirmed());
}

#[test]
fn a_client_confirms_its_handshake_on_handshake_done_and_discards_the_handshake_keys() {
    let mut crypto = one_rtt(Role::Client, Session::default());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 0)),
        Ok((FRAMES.to_vec(), false))
    );
    crypto.confirm_handshake();
    assert!(crypto.is_confirmed());
    assert!(!crypto.has_keys(Level::Handshake));
    let packet = peer_packet(HANDSHAKE.1, HANDSHAKE.1, LONG, 0);
    assert_eq!(
        open(&mut crypto, Level::Handshake, packet),
        Err(OpenError::NoKeys)
    );
}

#[test]
fn one_rtt_packets_carry_the_key_phase() {
    let mut crypto = one_rtt(Role::Client, Session::default());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, vec![SHORT; 20]),
        Err(OpenError::Malformed)
    );
    // Sealing sets the bit, whatever the first octet held.
    assert_eq!(
        sealed_by(
            &mut crypto,
            Level::OneRtt,
            SHORT | 0x04,
            0,
            (ONE_RTT.0, ONE_RTT.0)
        ),
        Ok(SHORT)
    );
    let mut empty = [];
    assert_eq!(
        crypto.seal(Level::OneRtt, number(1), 1, &mut empty),
        Err(SealError::Invalid)
    );
    let mut short = vec![SHORT; 20];
    assert_eq!(
        crypto.seal(Level::OneRtt, number(1), 1, &mut short),
        Err(SealError::Invalid)
    );
}

#[test]
fn key_updates_wait_for_confirmation_an_acknowledgment_and_the_previous_keys_to_go() {
    // Without 1-RTT keys there is nothing to update, acknowledge or discard.
    let mut crypto = new(Role::Client, Session::default());
    crypto.on_acknowledged(number(0));
    crypto.discard_previous_keys();
    assert!(!crypto.update_keys());
    let mut crypto = one_rtt(Role::Client, Session::default());
    assert!(!crypto.update_keys());
    crypto.confirm_handshake();
    assert!(!crypto.update_keys());
    crypto.on_acknowledged(number(5));
    assert!(!crypto.update_keys(), "nothing has been sent in the phase");
    sealed_by(&mut crypto, Level::OneRtt, SHORT, 3, (ONE_RTT.0, ONE_RTT.0)).unwrap();
    sealed_by(&mut crypto, Level::OneRtt, SHORT, 4, (ONE_RTT.0, ONE_RTT.0)).unwrap();
    crypto.on_acknowledged(number(2));
    assert!(
        !crypto.update_keys(),
        "the acknowledgment covers no packet of the phase"
    );
    crypto.on_acknowledged(number(3));
    assert!(crypto.update_keys());
    let one = phase_ids(1);
    assert_eq!(
        sealed_by(&mut crypto, Level::OneRtt, SHORT, 5, (one.0, ONE_RTT.0)),
        Ok(SHORT | 0x04)
    );
    crypto.on_acknowledged(number(5));
    assert!(
        !crypto.update_keys(),
        "the previous keys are still retained"
    );
    crypto.discard_previous_keys();
    assert!(crypto.update_keys());
    let two = phase_ids(2);
    assert_eq!(
        sealed_by(&mut crypto, Level::OneRtt, SHORT, 6, (two.0, ONE_RTT.0)),
        Ok(SHORT)
    );
}

#[test]
fn after_a_local_key_update_the_previous_keys_open_the_peer_until_its_new_phase_starts() {
    let mut crypto = confirmed(Session::default());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 10)),
        Ok((FRAMES.to_vec(), false))
    );
    assert!(crypto.update_keys());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 11)),
        Ok((FRAMES.to_vec(), false))
    );
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 13)),
        Ok((FRAMES.to_vec(), true))
    );
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 14)),
        Ok((FRAMES.to_vec(), false))
    );
    // A reordered packet of the old phase still opens.
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 12)),
        Ok((FRAMES.to_vec(), false))
    );
    // One numbered after the new phase's first is taken for the phase after: it fails.
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 15)),
        Err(OpenError::Unauthentic)
    );
    crypto.discard_previous_keys();
    crypto.discard_previous_keys();
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 12)),
        Err(OpenError::Unauthentic)
    );
}

#[test]
fn a_peer_key_update_updates_the_local_keys_and_keeps_the_previous_for_reordered_packets() {
    let mut crypto = one_rtt(Role::Client, Session::default());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 1)),
        Ok((FRAMES.to_vec(), false))
    );
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 3)),
        Ok((FRAMES.to_vec(), true))
    );
    let one = phase_ids(1);
    assert_eq!(
        sealed_by(&mut crypto, Level::OneRtt, SHORT, 0, (one.0, ONE_RTT.0)),
        Ok(SHORT | 0x04)
    );
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 2)),
        Ok((FRAMES.to_vec(), false))
    );
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 4)),
        Ok((FRAMES.to_vec(), false))
    );
    // The peer may update again; the phase after carries the bit of the phase before.
    crypto.discard_previous_keys();
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(2, 5)),
        Ok((FRAMES.to_vec(), true))
    );
}

#[test]
fn older_keys_after_newer_ones_are_a_key_update_error() {
    let key_update_error = Err(OpenError::Close(TransportErrorCode::KEY_UPDATE_ERROR));
    // A packet of the next phase numbered before one of the current phase.
    let mut crypto = one_rtt(Role::Client, Session::default());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 5)).is_ok());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 4)),
        key_update_error
    );
    // A packet of the current phase numbered before one opened with the previous keys.
    let mut crypto = confirmed(Session::default());
    assert!(crypto.update_keys());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 8)).is_ok());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 7)),
        key_update_error
    );
    // A packet of the current phase numbered before the highest of the phase before.
    let mut crypto = one_rtt(Role::Client, Session::default());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 9)).is_ok());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 10)).is_ok());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 12)).is_ok());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 11)).is_ok());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 8)),
        key_update_error
    );
}

#[test]
fn without_next_keys_there_is_no_key_update() {
    let session = Session {
        next_phase: None,
        ..Session::default()
    };
    let mut crypto = confirmed(session);
    assert!(!crypto.update_keys());
    // A packet of the other phase opens with the current key, and fails.
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 1)),
        Err(OpenError::Unauthentic)
    );
    // One that the current key does protect, with the other phase's bit, is a key update the endpoint cannot follow.
    let packet = peer_packet(ONE_RTT.1, ONE_RTT.1, SHORT | 0x04, 2);
    assert_eq!(
        open(&mut crypto, Level::OneRtt, packet),
        Err(OpenError::Close(TransportErrorCode::KEY_UPDATE_ERROR))
    );
}

#[test]
fn a_key_updates_at_half_its_confidentiality_limit_and_stops_at_the_limit() {
    let session = Session {
        confidentiality_limit: 4,
        ..Session::default()
    };
    let mut crypto = confirmed(session);
    // Phase 0's keys have no limit; phase 1's have 4 packets.
    assert!(crypto.update_keys());
    let one = phase_ids(1);
    for packet_number in 1..3 {
        assert_eq!(
            sealed_by(
                &mut crypto,
                Level::OneRtt,
                SHORT,
                packet_number,
                (one.0, ONE_RTT.0)
            ),
            Ok(SHORT | 0x04)
        );
    }
    // Not yet permitted: the previous keys are retained and nothing is acknowledged.
    for packet_number in 3..5 {
        assert_eq!(
            sealed_by(
                &mut crypto,
                Level::OneRtt,
                SHORT,
                packet_number,
                (one.0, ONE_RTT.0)
            ),
            Ok(SHORT | 0x04)
        );
    }
    let mut packet = plain(SHORT);
    assert_eq!(
        crypto.seal(Level::OneRtt, number(5), 1, &mut packet),
        Err(SealError::LimitReached)
    );
    // Once permitted, the next packet updates the keys first.
    crypto.discard_previous_keys();
    crypto.on_acknowledged(number(4));
    let two = phase_ids(2);
    assert_eq!(
        sealed_by(&mut crypto, Level::OneRtt, SHORT, 5, (two.0, ONE_RTT.0)),
        Ok(SHORT)
    );
}

#[test]
fn failures_across_all_keys_count_toward_the_integrity_limit() {
    let session = Session {
        integrity_limit: 2,
        ..Session::default()
    };
    let mut crypto = confirmed(session);
    // Phase 0's key has no limit, so its failures count without closing.
    assert_eq!(
        open(
            &mut crypto,
            Level::OneRtt,
            peer_packet(9, ONE_RTT.1, SHORT, 1)
        ),
        Err(OpenError::Unauthentic)
    );
    assert_eq!(
        open(
            &mut crypto,
            Level::OneRtt,
            peer_packet(9, ONE_RTT.1, SHORT, 2)
        ),
        Err(OpenError::Unauthentic)
    );
    // Phase 1's key permits 2: this third failure, under it, closes.
    assert_eq!(
        open(
            &mut crypto,
            Level::OneRtt,
            peer_packet(9, ONE_RTT.1, SHORT | 0x04, 3)
        ),
        Err(OpenError::Close(TransportErrorCode::AEAD_LIMIT_REACHED))
    );
}

#[test]
fn integrity_failures_at_the_handshake_levels_count_too() {
    let mut crypto = new(Role::Client, Session::default());
    crypto
        .initial
        .as_mut()
        .unwrap()
        .remote
        .packet
        .integrity_limit = 1;
    let forged = peer_packet(9, INITIAL.1, LONG, 0);
    assert_eq!(
        open(&mut crypto, Level::Initial, forged.clone()),
        Err(OpenError::Unauthentic)
    );
    assert_eq!(
        open(&mut crypto, Level::Initial, forged),
        Err(OpenError::Close(TransportErrorCode::AEAD_LIMIT_REACHED))
    );
}

const PROTOCOL_VIOLATION: Result<(), TransportErrorCode> =
    Err(TransportErrorCode::PROTOCOL_VIOLATION);
const KEY_UPDATE_ERROR: Result<(Vec<u8>, bool), OpenError> =
    Err(OpenError::Close(TransportErrorCode::KEY_UPDATE_ERROR));

/// A client whose session yields Handshake keys, then 1-RTT keys, on its first writes.
fn client_writing_keys() -> Crypto<Session> {
    let mut session = Session::default();
    session.writes.extend([
        (
            Vec::new(),
            Some(KeyChange::Handshake(keys(HANDSHAKE.0, HANDSHAKE.1))),
        ),
        (
            Vec::new(),
            Some(KeyChange::OneRtt(keys(ONE_RTT.0, ONE_RTT.1))),
        ),
    ]);
    new(Role::Client, session)
}

#[test]
fn an_earlier_level_carries_only_data_already_received() {
    let mut crypto = client_writing_keys();
    assert_eq!(
        crypto.receive_crypto(Level::Initial, 0, b"server hello"),
        Ok(())
    );
    assert!(crypto.write_handshake(&mut Vec::new()).unwrap().is_some());
    // Retransmissions of what was read, and empty frames, are ignored.
    assert_eq!(
        crypto.receive_crypto(Level::Initial, 0, b"server hello"),
        Ok(())
    );
    assert_eq!(crypto.receive_crypto(Level::Initial, 7, b"hello"), Ok(()));
    assert_eq!(crypto.receive_crypto(Level::Initial, 100, b""), Ok(()));
    assert_eq!(crypto.session().read.len(), 1);
    // Anything past it is not.
    assert_eq!(
        crypto.receive_crypto(Level::Initial, 7, b"hello!"),
        PROTOCOL_VIOLATION
    );
    assert_eq!(
        crypto.receive_crypto(Level::Initial, 12, b"x"),
        PROTOCOL_VIOLATION
    );
    assert_eq!(crypto.session().read.len(), 1);
}

#[test]
fn data_waiting_at_a_level_the_session_leaves_is_a_protocol_violation() {
    // Initial data past a gap when Handshake keys arrive.
    let mut crypto = client_writing_keys();
    assert_eq!(crypto.receive_crypto(Level::Initial, 0, b"hello"), Ok(()));
    assert_eq!(crypto.receive_crypto(Level::Initial, 10, b"late"), Ok(()));
    assert_eq!(
        crypto.write_handshake(&mut Vec::new()),
        Err(TransportErrorCode::PROTOCOL_VIOLATION)
    );
    // Handshake data past a gap when a client's 1-RTT keys arrive.
    let mut crypto = client_writing_keys();
    assert!(crypto.write_handshake(&mut Vec::new()).unwrap().is_some());
    assert_eq!(crypto.receive_crypto(Level::Handshake, 10, b"late"), Ok(()));
    assert_eq!(
        crypto.write_handshake(&mut Vec::new()),
        Err(TransportErrorCode::PROTOCOL_VIOLATION)
    );
    // Handshake data past a gap when a server's handshake completes; its 1-RTT keys came earlier.
    let mut crypto = one_rtt(Role::Server, Session::default());
    assert_eq!(crypto.receive_crypto(Level::Handshake, 10, b"late"), Ok(()));
    crypto.session.handshaking = false;
    assert_eq!(
        crypto.receive_crypto(Level::Handshake, 0, b"fin"),
        PROTOCOL_VIOLATION
    );
    assert!(!crypto.is_confirmed());
}

#[test]
fn a_client_replaces_its_initial_keys_after_a_retry_until_they_are_discarded() {
    let mut crypto = new(Role::Client, Session::default());
    crypto.replace_initial_keys(keys(7, 8));
    assert_eq!(
        sealed_by(&mut crypto, Level::Initial, LONG, 0, (7, 7)),
        Ok(LONG)
    );
    let packet = peer_packet(8, 8, LONG, 0);
    assert_eq!(
        open(&mut crypto, Level::Initial, packet),
        Ok((FRAMES.to_vec(), false))
    );
    let packet = peer_packet(INITIAL.1, INITIAL.1, LONG, 1);
    assert_eq!(
        open(&mut crypto, Level::Initial, packet),
        Err(OpenError::Unauthentic)
    );
    let mut crypto = one_rtt(Role::Client, Session::default());
    sealed_by(
        &mut crypto,
        Level::Handshake,
        LONG,
        0,
        (HANDSHAKE.0, HANDSHAKE.0),
    )
    .unwrap();
    crypto.replace_initial_keys(keys(7, 8));
    assert!(!crypto.has_keys(Level::Initial));
}

#[test]
fn no_key_update_before_the_handshake_is_confirmed_even_when_acknowledged() {
    let mut crypto = one_rtt(Role::Client, Session::default());
    sealed_by(&mut crypto, Level::OneRtt, SHORT, 0, (ONE_RTT.0, ONE_RTT.0)).unwrap();
    crypto.on_acknowledged(number(0));
    assert!(!crypto.update_keys());
    crypto.confirm_handshake();
    assert!(crypto.update_keys());
}

#[test]
fn each_key_phase_needs_an_acknowledgment_of_its_own_packets() {
    let mut crypto = confirmed(Session::default());
    assert!(crypto.update_keys());
    crypto.discard_previous_keys();
    assert!(!crypto.update_keys(), "nothing is sent in the new phase");
    crypto.on_acknowledged(number(0));
    assert!(!crypto.update_keys(), "packet 0 is of the old phase");
    sealed_by(
        &mut crypto,
        Level::OneRtt,
        SHORT,
        1,
        (phase_ids(1).0, ONE_RTT.0),
    )
    .unwrap();
    crypto.on_acknowledged(number(0));
    assert!(!crypto.update_keys());
    crypto.on_acknowledged(number(1));
    assert!(crypto.update_keys());
}

#[test]
fn a_key_updates_itself_at_half_its_confidentiality_limit_once_permitted() {
    let session = Session {
        confidentiality_limit: 4,
        ..Session::default()
    };
    let mut crypto = confirmed(session);
    assert!(crypto.update_keys());
    crypto.discard_previous_keys();
    let one = phase_ids(1);
    assert_eq!(
        sealed_by(&mut crypto, Level::OneRtt, SHORT, 1, (one.0, ONE_RTT.0)),
        Ok(SHORT | 0x04)
    );
    crypto.on_acknowledged(number(1));
    assert_eq!(
        sealed_by(&mut crypto, Level::OneRtt, SHORT, 2, (one.0, ONE_RTT.0)),
        Ok(SHORT | 0x04)
    );
    // Two of four sealed: the third packet updates first.
    let two = phase_ids(2);
    assert_eq!(
        sealed_by(&mut crypto, Level::OneRtt, SHORT, 3, (two.0, ONE_RTT.0)),
        Ok(SHORT)
    );
}

#[test]
fn the_packet_numbers_of_each_phase_bound_the_next() {
    // A peer update numbered before the packet that started the current phase.
    let mut crypto = one_rtt(Role::Client, Session::default());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 1)).is_ok());
    assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 5)).is_ok());
    crypto.discard_previous_keys();
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(2, 4)),
        KEY_UPDATE_ERROR
    );
    // The lowest of the current phase bounds the previous: packet 9 of the old phase, after packet 8 of the new, opens with no key.
    let mut crypto = confirmed(Session::default());
    assert!(crypto.update_keys());
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 10)),
        Ok((FRAMES.to_vec(), true))
    );
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 8)),
        Ok((FRAMES.to_vec(), false))
    );
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(0, 9)),
        Err(OpenError::Unauthentic)
    );
    // The highest of the current phase, not the latest, bounds the next.
    let mut crypto = one_rtt(Role::Client, Session::default());
    for packet_number in [5, 9, 7] {
        assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(0, packet_number)).is_ok());
    }
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 8)),
        KEY_UPDATE_ERROR
    );
    // The highest of the previous phase bounds the current.
    let mut crypto = confirmed(Session::default());
    assert!(crypto.update_keys());
    for packet_number in [9, 7] {
        assert!(open(&mut crypto, Level::OneRtt, peer_one_rtt(0, packet_number)).is_ok());
    }
    assert_eq!(
        open(&mut crypto, Level::OneRtt, peer_one_rtt(1, 8)),
        KEY_UPDATE_ERROR
    );
}
