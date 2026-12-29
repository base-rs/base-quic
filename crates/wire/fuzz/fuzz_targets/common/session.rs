// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Toy keys and a scripted session for the fuzz targets of `base_quic::crypto` and `base_quic::retry`, so that the fuzzer explores the key schedule, reassembly and tokens rather than the cipher.

use base_endpoint::tls::TlsSession;
use base_quic::protection::TAG_SIZE;
use base_quic::tls::{
    CryptoError, DirectionalKeys, HeaderKey, KeyChange, Keys, Level, PacketKey, PacketKeys,
    QuicSession, SAMPLE_SIZE,
};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

/// The confidentiality limit of every toy key, which the Retry target lowers so that its keys change; the crypto targets keep the default, no limit at all.
pub static CONFIDENTIALITY_LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);

/// A payload key that XORs the payload with its identifier and tags it with a hash of its identifier, the packet number, the header and the ciphertext.
pub struct Key(pub u64);

impl Key {
    /// A SipHash of the identifier, the packet number, the header and the ciphertext, twice with different prefixes: a changed bit cancels out of no sum, so that a corrupted packet fails as under a real AEAD.
    pub fn tag(&self, packet_number: u64, header: &[u8], ciphertext: &[u8]) -> [u8; TAG_SIZE] {
        let mut tag = [0; TAG_SIZE];
        for (half, prefix) in tag.as_chunks_mut::<8>().0.iter_mut().zip([0_u8, 1]) {
            let mut hasher = DefaultHasher::new();
            (prefix, self.0, packet_number, header, ciphertext).hash(&mut hasher);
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
        plaintext.iter_mut().for_each(|byte| *byte ^= self.0 as u8);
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
        ciphertext.iter_mut().for_each(|byte| *byte ^= self.0 as u8);
        Ok(ciphertext)
    }

    fn confidentiality_limit(&self) -> u64 {
        CONFIDENTIALITY_LIMIT.load(Ordering::Relaxed)
    }

    fn integrity_limit(&self) -> u64 {
        u64::MAX
    }
}

/// A header key whose mask mixes the sample with its identifier.
pub struct Mask(pub u8);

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

/// The keys of key phase `phase` for the endpoint whose packets the even identifiers protect, or the odd ones.
pub fn phase_keys(even: bool, phase: u64) -> PacketKeys<Key> {
    let (local, remote) = (2 * phase, 2 * phase + 1);
    if even {
        PacketKeys {
            local: Key(local),
            remote: Key(remote),
        }
    } else {
        PacketKeys {
            local: Key(remote),
            remote: Key(local),
        }
    }
}

/// Directional keys of identifier `id`.
pub fn directional(id: u8) -> DirectionalKeys<Key, Mask> {
    DirectionalKeys {
        packet: Key(u64::from(id) | 1 << 32),
        header: Mask(id),
    }
}

/// A session that records what it reads, and yields the scripted writes, then keys of every phase.
#[derive(Default)]
pub struct Session {
    pub read: [Vec<u8>; 3],
    pub writes: Vec<KeyChange<Key, Mask>>,
    pub even: bool,
    pub next_phase: u64,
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
        let index = match level {
            Level::Initial => 0,
            Level::Handshake => 1,
            Level::OneRtt => 2,
        };
        self.read[index].extend_from_slice(data);
        Ok(())
    }

    fn write_handshake(&mut self, _output: &mut Vec<u8>) -> Option<KeyChange<Key, Mask>> {
        if self.writes.is_empty() {
            None
        } else {
            Some(self.writes.remove(0))
        }
    }

    fn is_handshaking(&self) -> bool {
        true
    }

    fn alert(&self) -> Option<u8> {
        None
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        None
    }

    fn next_packet_keys(&mut self) -> Option<PacketKeys<Key>> {
        self.next_phase += 1;
        Some(phase_keys(self.even, self.next_phase))
    }
}

/// Keys for both directions from two identifiers.
pub fn keys(local: u8, remote: u8) -> Keys<Key, Mask> {
    Keys {
        local: directional(local),
        remote: directional(remote),
    }
}
