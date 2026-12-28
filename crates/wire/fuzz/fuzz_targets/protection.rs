// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Removes header protection from arbitrary packets and opens them, which must fail cleanly rather than panic, and checks that a packet sealed with any first octet, packet number offset and packet number gives back its header, packet number and payload. The keys are toys, so that the fuzzer explores the bounds and masking rather than the cipher.

#![no_main]

use base_quic::protection::{TAG_SIZE, open, remove_header_protection, seal};
use base_quic::tls::{CryptoError, DirectionalKeys, HeaderKey, PacketKey, SAMPLE_SIZE};
use base_quic::wire::PacketNumber;
use libfuzzer_sys::fuzz_target;

/// A mask that mixes the whole sample, with the first octet's three high bits clear, as every provider's.
struct ToyHeader;

impl HeaderKey for ToyHeader {
    fn mask(&self, sample: &[u8; SAMPLE_SIZE]) -> [u8; 5] {
        let mut mask = [0; 5];
        for (index, byte) in sample.iter().enumerate() {
            mask[index % 5] ^= byte.rotate_left(index as u32);
        }
        mask[0] &= 0x1f;
        mask
    }
}

/// A cipher that XORs the payload with a byte of the packet number, and a tag that sums the header, the packet number and the ciphertext.
struct ToyPacket;

impl ToyPacket {
    fn tag(packet_number: u64, header: &[u8], ciphertext: &[u8]) -> [u8; TAG_SIZE] {
        let mut tag = packet_number.to_le_bytes().repeat(2);
        for (index, byte) in header.iter().chain(ciphertext).enumerate() {
            tag[index % TAG_SIZE] = tag[index % TAG_SIZE].wrapping_add(*byte).rotate_left(3);
        }
        tag.try_into().unwrap()
    }
}

impl PacketKey for ToyPacket {
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<(), CryptoError> {
        let size = payload.len().checked_sub(TAG_SIZE).ok_or(CryptoError)?;
        let (plaintext, tag) = payload.split_at_mut(size);
        plaintext
            .iter_mut()
            .for_each(|byte| *byte ^= packet_number as u8);
        tag.copy_from_slice(&Self::tag(packet_number, header, plaintext));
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
        if *tag != Self::tag(packet_number, header, ciphertext) {
            return Err(CryptoError);
        }
        ciphertext
            .iter_mut()
            .for_each(|byte| *byte ^= packet_number as u8);
        Ok(ciphertext)
    }

    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }

    fn integrity_limit(&self) -> u64 {
        u64::MAX
    }
}

/// The packet number offset, the largest packet number received, the packet number to seal, and the packet.
type Input<'a> = (u8, Option<u64>, u64, &'a [u8]);

fuzz_target!(|input: Input<'_>| {
    let (offset, largest, packet_number, bytes) = input;
    let offset = usize::from(offset % 64);
    let at_first_octet = offset == 0;
    let keys = DirectionalKeys {
        packet: ToyPacket,
        header: ToyHeader,
    };

    // An arbitrary packet: it unprotects to a header within it, or not at all, and opens or fails.
    let mut packet = bytes.to_vec();
    let largest = largest.and_then(PacketNumber::new);
    if let Ok(header) = remove_header_protection(&keys.header, largest, offset, &mut packet) {
        assert!(header.size() <= offset + 4 && header.size() + TAG_SIZE <= packet.len());
        let _ = open(&keys.packet, header, &mut packet);
    }

    // The same bytes as a packet to seal, padded to the least size a sample needs. A packet number cannot start at the first octet.
    let mut packet = bytes.to_vec();
    if at_first_octet {
        packet.resize(packet.len().max(20), 0);
        assert_eq!(
            seal(&keys, PacketNumber::MAX, 0, &mut packet),
            Err(CryptoError)
        );
        return;
    }
    if packet.len() < offset + 20 {
        packet.resize(offset + 20, 0);
    }
    let packet_number = PacketNumber::new(packet_number & PacketNumber::MAX.value()).unwrap();
    let size = usize::from(packet[0] & 0x03) + 1;
    // Sealing writes the packet number over whatever the bytes held.
    let mut unprotected = packet.clone();
    unprotected[offset..offset + size]
        .copy_from_slice(&packet_number.value().to_be_bytes()[8 - size..]);
    let end = packet.len() - TAG_SIZE;
    seal(&keys, packet_number, offset, &mut packet).unwrap();
    let largest = packet_number
        .value()
        .checked_sub(1)
        .and_then(PacketNumber::new);
    let header = remove_header_protection(&keys.header, largest, offset, &mut packet).unwrap();
    assert_eq!(
        (header.first_octet(), header.packet_number(), header.size()),
        (unprotected[0], packet_number, offset + size)
    );
    assert_eq!(packet[..offset + size], unprotected[..offset + size]);
    assert_eq!(
        open(&keys.packet, header, &mut packet).unwrap(),
        &unprotected[offset + size..end]
    );
});
