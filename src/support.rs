// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! What the tests of several modules share: the default provider's client and server, with a certificate made for the test, and an endpoint that exchanges handshake packets through [`Crypto`] alone.

use crate::crypto::{Crypto, OpenError};
use crate::tls::{Level, QuicConnection};
use crate::wire::PacketNumber;
use base_endpoint::tls::{Acceptor, Configuration, Connector, Identity, TrustStore};

pub(crate) mod faulty;

/// A datagram received into a buffer of its own, as a connection takes it.
pub(crate) fn owned(datagram: &[u8]) -> base_buffer::OwnedBuffer {
    base_buffer::OwnedBuffer::from(datagram.to_vec())
}

/// A client and a server of the default provider, the client trusting the server's self-signed certificate for `localhost`.
pub(crate) fn providers() -> (Connector, Acceptor) {
    providers_for(vec!["localhost".to_owned()])
}

/// A client and a server of the default provider, the client trusting the server's self-signed certificate for `names`, which make it as large as a test needs.
pub(crate) fn providers_for(names: Vec<String>) -> (Connector, Acceptor) {
    let (certificate, key) = certificate(names);
    providers_of(&certificate, &key)
}

/// A self-signed certificate for `names` and its private key, in PEM.
pub(crate) fn certificate(names: Vec<String>) -> (String, String) {
    let generated = rcgen::generate_simple_self_signed(names).unwrap();
    (generated.cert.pem(), generated.signing_key.serialize_pem())
}

/// A client and a server of the default provider, the server with `certificate` and `key` in PEM, which the client trusts.
pub(crate) fn providers_of(certificate: &str, key: &str) -> (Connector, Acceptor) {
    let identity = Identity::parse_pem(certificate.as_bytes(), key.as_bytes()).unwrap();
    let acceptor = Acceptor::new(&Configuration::new().with_identity(identity)).unwrap();
    let trust_store = TrustStore::parse_pem(certificate.as_bytes()).unwrap();
    let connector = Connector::new(&Configuration::new().with_trust_store(trust_store)).unwrap();
    (connector, acceptor)
}

/// The most handshake data a test packet carries, so that a flight takes several packets.
const CHUNK_SIZE: usize = 300;

/// An endpoint whose packets have a first octet and a four-byte packet number for a header, and carry handshake data after its CRYPTO offset.
pub(crate) struct Endpoint {
    pub(crate) crypto: Crypto<QuicConnection>,
    /// The next packet number and the largest received, at each level.
    pub(crate) next: [u64; 3],
    pub(crate) largest: [Option<PacketNumber>; 3],
}

pub(crate) fn index(level: Level) -> usize {
    match level {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::OneRtt => 2,
    }
}

impl Endpoint {
    /// Seals a packet at `level` carrying `payload`: a long header's first octet for Initial and Handshake, a short header's for 1-RTT, then a four-byte packet number.
    pub(crate) fn seal(&mut self, level: Level, payload: &[u8]) -> (Level, Vec<u8>) {
        let first = if level == Level::OneRtt { 0x43 } else { 0xc3 };
        let mut packet = vec![first, 0, 0, 0, 0];
        packet.extend_from_slice(payload);
        packet.resize(packet.len() + 16, 0);
        let number = PacketNumber::new(self.next[index(level)]).unwrap();
        self.next[index(level)] += 1;
        self.crypto.seal(level, number, 1, &mut packet).unwrap();
        (level, packet)
    }

    /// The packets carrying the handshake data the session has to send, each with its CRYPTO offset before the data.
    pub(crate) fn flush(&mut self) -> Vec<(Level, Vec<u8>)> {
        let mut packets = Vec::new();
        let mut output = Vec::new();
        while let Some(data) = self.crypto.write_handshake(&mut output).unwrap() {
            for (chunk, piece) in output.chunks(CHUNK_SIZE).enumerate() {
                let offset = data.offset + (chunk * CHUNK_SIZE) as u64;
                let payload = [&offset.to_be_bytes()[..], piece].concat();
                packets.push(self.seal(data.level, &payload));
            }
            output.clear();
        }
        packets
    }

    /// Opens a packet at `level`, returning its payload and whether a key phase started with it.
    pub(crate) fn open(
        &mut self,
        level: Level,
        mut packet: Vec<u8>,
    ) -> Result<(Vec<u8>, bool), OpenError> {
        let opened = self
            .crypto
            .open(level, self.largest[index(level)], 1, &mut packet)?;
        let number = opened.header.packet_number();
        let largest = &mut self.largest[index(level)];
        *largest = (*largest).max(Some(number));
        Ok((opened.plaintext.to_vec(), opened.key_phase_started))
    }

    /// Receives `packets`, those of each level in reverse, so that the CRYPTO data arrives out of order, returning the packets of the handshake data it has to send in reply. It writes after each packet, as a connection does, since the session yields the next level's keys only then.
    pub(crate) fn receive(&mut self, mut packets: Vec<(Level, Vec<u8>)>) -> Vec<(Level, Vec<u8>)> {
        packets.reverse();
        packets.sort_by_key(|(level, _)| index(*level));
        let mut reply = Vec::new();
        for (level, packet) in packets {
            let (payload, _) = self.open(level, packet).unwrap();
            let (offset, data) = payload.split_at(8);
            let offset = u64::from_be_bytes(offset.try_into().unwrap());
            self.crypto.receive_crypto(level, offset, data).unwrap();
            reply.extend(self.flush());
        }
        reply
    }
}
