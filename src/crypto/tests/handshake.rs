// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A handshake between the default provider's client and server, through [`Crypto`] alone: CRYPTO data, out of order, in packets sealed and opened at each level, then key updates in both directions.

use super::super::{Crypto, OpenError};
use crate::tls::{Level, QuicAccept, QuicConnect, QuicConnection, QuicSession, Version};
use crate::transport_parameters::Role;
use crate::wire::PacketNumber;
use base_endpoint::tls::{Acceptor, Configuration, Connector, Identity, TrustStore};

/// A self-signed certificate for `localhost`, valid until 2126, and its P-256 key, made for these tests with `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 36525 -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=serverAuth`.
const CERTIFICATE: &[u8] = include_bytes!("localhost.pem");
const KEY: &[u8] = include_bytes!("localhost.key");

const CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// The most handshake data a test packet carries, so that a flight takes several packets.
const CHUNK_SIZE: usize = 300;

struct Endpoint {
    crypto: Crypto<QuicConnection>,
    /// The next packet number and the largest received, at each level.
    next: [u64; 3],
    largest: [Option<PacketNumber>; 3],
}

fn index(level: Level) -> usize {
    match level {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::OneRtt => 2,
    }
}

impl Endpoint {
    /// Seals a packet at `level` carrying `payload`: a long header's first octet for Initial and Handshake, a short header's for 1-RTT, then a four-byte packet number.
    fn seal(&mut self, level: Level, payload: &[u8]) -> (Level, Vec<u8>) {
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
    fn flush(&mut self) -> Vec<(Level, Vec<u8>)> {
        let mut packets = Vec::new();
        let mut output = Vec::new();
        while let Some(data) = self.crypto.write_handshake(&mut output) {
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
    fn open(&mut self, level: Level, mut packet: Vec<u8>) -> Result<(Vec<u8>, bool), OpenError> {
        let opened = self
            .crypto
            .open(level, self.largest[index(level)], 1, &mut packet)?;
        let number = opened.header.packet_number();
        let largest = &mut self.largest[index(level)];
        *largest = (*largest).max(Some(number));
        Ok((opened.plaintext.to_vec(), opened.key_phase_started))
    }

    /// Receives `packets`, those of each level in reverse, so that the CRYPTO data arrives out of order, returning the packets of the handshake data it has to send in reply. It writes after each packet, as a connection does, since the session yields the next level's keys only then.
    fn receive(&mut self, mut packets: Vec<(Level, Vec<u8>)>) -> Vec<(Level, Vec<u8>)> {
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

/// A connected client and server, the client's handshake confirmed as `HANDSHAKE_DONE` would.
fn connect() -> (Endpoint, Endpoint) {
    let identity = Identity::parse_pem(CERTIFICATE, KEY).unwrap();
    let acceptor = Acceptor::new(&Configuration::new().with_identity(identity)).unwrap();
    let trust_store = TrustStore::parse_pem(CERTIFICATE).unwrap();
    let connector = Connector::new(&Configuration::new().with_trust_store(trust_store)).unwrap();

    let session = connector
        .connect("localhost", Version::V1, b"client parameters")
        .unwrap();
    let initial = connector.initial_keys(Version::V1, &CONNECTION_ID).unwrap();
    let mut client = Endpoint {
        crypto: Crypto::new(Role::Client, session, initial),
        next: [0; 3],
        largest: [None; 3],
    };
    let session = acceptor.accept(Version::V1, b"server parameters").unwrap();
    let initial = acceptor.initial_keys(Version::V1, &CONNECTION_ID).unwrap();
    let mut server = Endpoint {
        crypto: Crypto::new(Role::Server, session, initial),
        next: [0; 3],
        largest: [None; 3],
    };

    // The client's Initial flight, the server's Initial and Handshake flights, the client's Finished, and the server's session tickets.
    let hello = client.flush();
    assert!(hello.iter().all(|(level, _)| *level == Level::Initial));
    let flight = server.receive(hello);
    assert!(
        flight
            .iter()
            .filter(|(level, _)| *level == Level::Handshake)
            .count()
            > 1,
        "the flight takes several packets"
    );
    let finished = client.receive(flight);
    assert!(!client.crypto.session().is_handshaking());
    assert!(
        !client.crypto.has_keys(Level::Initial),
        "sealing a Handshake packet discarded them"
    );
    let tickets = server.receive(finished);
    assert!(!server.crypto.has_keys(Level::Initial));
    assert!(server.crypto.is_confirmed());
    assert!(!server.crypto.has_keys(Level::Handshake));
    assert!(tickets.iter().all(|(level, _)| *level == Level::OneRtt));
    assert!(client.receive(tickets).is_empty());
    client.crypto.confirm_handshake();
    assert!(!client.crypto.has_keys(Level::Handshake));
    assert_eq!(
        client.crypto.session().peer_transport_parameters(),
        Some(&b"server parameters"[..])
    );
    assert_eq!(
        server.crypto.session().peer_transport_parameters(),
        Some(&b"client parameters"[..])
    );
    (client, server)
}

/// Sends a 1-RTT packet from `from` to `to`, returning whether a key phase started with it, and acknowledges it.
fn exchange(from: &mut Endpoint, to: &mut Endpoint) -> bool {
    let (level, packet) = from.seal(Level::OneRtt, b"application data");
    let (payload, started) = to.open(level, packet).unwrap();
    assert_eq!(payload, b"application data");
    from.crypto
        .on_acknowledged(PacketNumber::new(from.next[2] - 1).unwrap());
    started
}

#[test]
fn a_handshake_moves_through_every_level_and_discards_each_on_schedule() {
    let (mut client, mut server) = connect();
    assert!(!exchange(&mut client, &mut server));
    assert!(!exchange(&mut server, &mut client));
}

#[test]
fn either_endpoint_updates_the_keys_and_the_other_follows() {
    let (mut client, mut server) = connect();
    exchange(&mut client, &mut server);
    exchange(&mut server, &mut client);
    for round in 0..4 {
        let (initiator, responder) = if round % 2 == 0 {
            (&mut client, &mut server)
        } else {
            (&mut server, &mut client)
        };
        // A packet of the old phase, sent before the update, arrives after the first of the new phase.
        let (_, late) = initiator.seal(Level::OneRtt, b"late");
        assert!(initiator.crypto.update_keys(), "round {round}");
        assert!(
            exchange(initiator, responder),
            "the responder follows the update"
        );
        assert_eq!(responder.open(Level::OneRtt, late).unwrap().0, b"late");
        assert!(
            exchange(responder, initiator),
            "the initiator's new phase starts"
        );
        assert!(!exchange(initiator, responder));
        initiator.crypto.discard_previous_keys();
        responder.crypto.discard_previous_keys();
    }
}
