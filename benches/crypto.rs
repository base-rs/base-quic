// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times protecting and unprotecting a full-size 1-RTT packet through [`base_quic::crypto::Crypto`], which chooses the keys, counts the packet and handles its key phase, and through [`base_quic::protection`] with the same keys, so that the difference is what `Crypto` adds per packet.
//!
//! The keys are the default provider's Initial keys, AES-128-GCM, which a session gives as 1-RTT keys, standing in for the handshake. The provider negotiates AES-256-GCM for 1-RTT packets by default, whose four more AES rounds cost more per block; `benches/connection.rs` uses the keys a handshake negotiates. Run with `cargo bench -p base-quic --bench crypto -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per operation. Opening cases copy the sealed packet into place before each open.

use base_endpoint::tls::{Configuration, Connector, TlsSession, Verification};
use base_quic::crypto::Crypto;
use base_quic::protection::{TAG_SIZE, open, remove_header_protection, seal};
use base_quic::tls::{
    KeyChange, Keys, Level, PacketKeys, QuicConnect, QuicHeaderKey, QuicPacketKey, QuicSession,
    SessionKeys, Version,
};
use base_quic::transport_parameters::Role;
use base_quic::wire::PacketNumber;
use std::{hint::black_box, io, time::Instant};

/// Where the packet number starts: after a short header's first octet and an 8-byte connection identifier.
const OFFSET: usize = 9;

/// A short header's first octet, with a four-byte packet number and key phase 0.
const FIRST: u8 = 0x43;

/// A 1200-byte 1-RTT packet.
fn packet() -> Vec<u8> {
    let mut packet = vec![0x5a; 1200];
    packet[0] = FIRST;
    packet
}

/// A session that yields 1-RTT keys at once: the client's Initial keys for both directions, so that what one endpoint seals, it opens.
struct Session(Connector);

impl Session {
    fn keys(&self) -> Keys<QuicPacketKey, QuicHeaderKey> {
        let keys = |connection_id: u8| {
            self.0
                .initial_keys(Version::V1, &[connection_id; 8])
                .unwrap()
                .local
        };
        Keys {
            local: keys(1),
            remote: keys(1),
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
    type PacketKey = QuicPacketKey;
    type HeaderKey = QuicHeaderKey;

    fn read_handshake(&mut self, _level: Level, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }

    fn write_handshake(
        &mut self,
        _output: &mut Vec<u8>,
    ) -> Option<KeyChange<QuicPacketKey, QuicHeaderKey>> {
        Some(KeyChange::OneRtt(self.keys()))
    }

    fn is_handshaking(&self) -> bool {
        false
    }

    fn alert(&self) -> Option<u8> {
        None
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        None
    }

    fn next_packet_keys(&mut self) -> Option<PacketKeys<QuicPacketKey>> {
        let keys = self.keys();
        Some(PacketKeys {
            local: keys.local.packet,
            remote: keys.remote.packet,
        })
    }
}

/// A client connection with 1-RTT keys.
fn connection() -> Crypto<Session> {
    let connector =
        Connector::new(&Configuration::new().with_verification(Verification::None)).unwrap();
    let session = Session(connector);
    let initial = session.keys();
    let mut crypto = Crypto::new(Role::Client, session, initial);
    crypto.write_handshake(&mut Vec::new()).unwrap().unwrap();
    assert!(crypto.has_keys(Level::OneRtt));
    crypto
}

fn time(iterations: u64, mut operation: impl FnMut(u64)) -> f64 {
    let start = Instant::now();
    for iteration in 0..iterations {
        operation(black_box(iteration));
    }
    start.elapsed().as_nanos() as f64 / iterations as f64
}

fn main() {
    // `cargo bench` passes `--bench`; `cargo test --all-targets` runs this too, briefly, without it.
    let benchmarking = std::env::args().any(|argument| argument == "--bench");
    let arguments: Vec<String> = std::env::args()
        .skip(1)
        .filter(|argument| argument != "--bench")
        .collect();
    // Fewer than the 2²² packets after which `Crypto` tries a key update, at half of AES-128-GCM's confidentiality limit.
    let iterations = arguments
        .get(1)
        .map_or(if benchmarking { 1_000_000 } else { 1000 }, |count| {
            count.parse().unwrap()
        });
    let keys: SessionKeys<Session> = connection().session().keys();
    let (mut sealing, mut opening) = (connection(), connection());
    let mut sealed = packet();
    seal(
        &keys.local,
        PacketNumber::new(2).unwrap(),
        OFFSET,
        &mut sealed,
    )
    .unwrap();
    let largest = Some(PacketNumber::new(1).unwrap());
    let plaintext = sealed.len() - OFFSET - 4 - TAG_SIZE;
    let (keys, sealed) = (&keys, &sealed);
    let mut buffers: [Vec<u8>; 4] = std::array::from_fn(|_| packet());
    let [
        seal_buffer,
        crypto_seal_buffer,
        open_buffer,
        crypto_open_buffer,
    ] = &mut buffers;

    // Sealing in place masks the first octet, which states the packet number's size, so each seal starts from the unprotected one.
    let cases: [(&str, &mut dyn FnMut(u64)); 4] = [
        ("seal", &mut |iteration| {
            seal_buffer[0] = FIRST;
            seal(
                &keys.local,
                PacketNumber::new(iteration).unwrap(),
                OFFSET,
                seal_buffer,
            )
            .unwrap();
        }),
        ("crypto-seal", &mut |iteration| {
            crypto_seal_buffer[0] = FIRST;
            sealing
                .seal(
                    Level::OneRtt,
                    PacketNumber::new(iteration).unwrap(),
                    OFFSET,
                    crypto_seal_buffer,
                )
                .unwrap();
        }),
        ("open", &mut |_| {
            open_buffer.copy_from_slice(sealed);
            let header =
                remove_header_protection(&keys.remote.header, largest, OFFSET, open_buffer)
                    .unwrap();
            assert_eq!(
                open(&keys.remote.packet, header, open_buffer)
                    .unwrap()
                    .len(),
                plaintext
            );
        }),
        ("crypto-open", &mut |_| {
            crypto_open_buffer.copy_from_slice(sealed);
            let opened = opening
                .open(Level::OneRtt, largest, OFFSET, crypto_open_buffer)
                .unwrap();
            assert_eq!(opened.plaintext.len(), plaintext);
        }),
    ];
    for (name, operation) in cases {
        if arguments.first().is_none_or(|case| case == name) {
            println!("{name}: {:.2} ns", time(iterations, operation));
        }
    }
}
