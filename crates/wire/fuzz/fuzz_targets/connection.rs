// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A server's connection takes what the fuzzer sends it, after the handshake if the first byte asks: raw datagrams, and packets of every level that the harness seals with the keys the server opens, so that their frames reach it, around the passing of time, its own sending, pinging and closing, and the application's reading of its streams. The server's session is scripted: it moves to Handshake keys and 1-RTT keys on the client's first Initial handshake data, and completes on its first Handshake data. It checks that the server never writes a datagram larger than 1200 bytes, sends nothing once closed, and sends at most three times what it received before any Handshake packet could have validated the client's address.

#![no_main]

use base_buffer::{BufferList, OwnedBuffer};
use base_endpoint::tls::TlsSession;
use base_quic::connection::{Connection, DATAGRAM_SIZE, State};
use base_quic::protection;
use base_quic::stream::{ReadError, StreamId};
use base_quic::tls::{
    DirectionalKeys, KeyChange, Keys, Level, PacketKeys, QuicAccept, QuicConnect, QuicSession,
    TAG_SIZE,
};
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::{
    ConnectionId, Header, LongHeaderFields, LongPacketType, PacketNumber, ShortHeaderFields,
    VarInt, Version,
};
use libfuzzer_sys::fuzz_target;
use std::io;
use std::time::Duration;

#[path = "common/provider.rs"]
mod provider;
#[path = "common/session.rs"]
mod session;
use provider::Provider;
use session::{Key, Mask, directional, keys, phase_keys};

/// A server session that moves through the handshake's levels on a script.
struct Scripted {
    /// 0 before the client's handshake data, 1 and 2 while writing the first flight, 3 once it is written, 4 once complete.
    stage: u8,
    parameters: Vec<u8>,
    alert: Option<u8>,
    next_phase: u64,
}

impl TlsSession for Scripted {
    fn negotiated_protocol(&self) -> Option<&[u8]> {
        None
    }

    fn peer_certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> + Send {
        std::iter::empty()
    }
}

impl QuicSession for Scripted {
    type PacketKey = Key;
    type HeaderKey = Mask;

    fn read_handshake(&mut self, level: Level, data: &[u8]) -> io::Result<()> {
        // Handshake data that starts with 0xff fails, with the alert after it, if any.
        if let [0xff, rest @ ..] = data {
            self.alert = rest.first().copied();
            return Err(io::Error::new(io::ErrorKind::InvalidData, "refused"));
        }
        match (level, self.stage) {
            (Level::Initial, 0) => self.stage = 1,
            (Level::Handshake, 3) => self.stage = 4,
            _ => {}
        }
        Ok(())
    }

    fn write_handshake(&mut self, output: &mut Vec<u8>) -> Option<KeyChange<Key, Mask>> {
        match self.stage {
            1 => {
                output.extend_from_slice(b"server hello");
                self.stage = 2;
                Some(KeyChange::Handshake(keys(20, 21)))
            }
            2 => {
                output.extend_from_slice(&[b'e'; 900]);
                self.stage = 3;
                Some(KeyChange::OneRtt(keys(10, 11)))
            }
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.stage < 4
    }

    fn alert(&self) -> Option<u8> {
        self.alert
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        (self.stage > 0).then_some(&self.parameters[..])
    }

    fn next_packet_keys(&mut self) -> Option<PacketKeys<Key>> {
        self.next_phase += 1;
        Some(phase_keys(true, self.next_phase))
    }
}

/// The toy provider's Initial keys, with sessions that follow the script and receive `parameters`.
struct Acceptor {
    parameters: Vec<u8>,
}

impl QuicAccept for Acceptor {
    type Session = Scripted;

    fn initial_keys(
        &self,
        version: base_quic::tls::Version,
        connection_id: &[u8],
    ) -> io::Result<Keys<Key, Mask>> {
        QuicAccept::initial_keys(&Provider, version, connection_id)
    }

    fn accept(
        &self,
        _version: base_quic::tls::Version,
        _transport_parameters: &[u8],
    ) -> io::Result<Scripted> {
        Ok(Scripted {
            stage: 0,
            parameters: self.parameters.clone(),
            alert: None,
            next_phase: 0,
        })
    }
}

/// The client, as the harness plays it: the keys the server opens with, and the next packet number of each level.
struct Client {
    version: Version,
    source: ConnectionId,
    destination: ConnectionId,
    keys: [DirectionalKeys<Key, Mask>; 3],
    next: [u64; 3],
}

impl Client {
    /// A datagram with a packet at `level` carrying `payload`, whose packet number is the next one moved by `delta`, `flip` XORed into its first octet before protection, padded to 1200 bytes if `pad`.
    fn packet(
        &mut self,
        level: usize,
        payload: &[u8],
        delta: i8,
        flip: u8,
        pad: bool,
    ) -> Option<Vec<u8>> {
        let number = self.next[level].checked_add_signed(i64::from(delta))?;
        self.next[level] = self.next[level].max(number + 1);
        let packet_number = PacketNumber::new(number)?;
        let packet_number_size = 4;
        let mut output = vec![0; DATAGRAM_SIZE];
        let (layout, header_size) = if level == 2 {
            let fields = ShortHeaderFields {
                destination: &self.destination,
                spin: false,
                key_phase: false,
                packet_number_size,
                fixed_bit: true,
            };
            (None, fields.encode(&mut output)?)
        } else {
            let fields = LongHeaderFields {
                version: self.version,
                packet_type: [LongPacketType::Initial, LongPacketType::Handshake][level],
                destination: &self.destination,
                source: &self.source,
                token: &[],
                packet_number_size,
                fixed_bit: true,
            };
            let layout = fields.encode(&mut output)?;
            (Some(layout), layout.packet_number_offset())
        };
        let start = header_size + packet_number_size;
        let end = (start + payload.len()).min(DATAGRAM_SIZE - TAG_SIZE);
        output[start..end].copy_from_slice(&payload[..end - start]);
        if !pad {
            output.truncate(end + TAG_SIZE);
        }
        if let Some(layout) = layout {
            let size = output.len() - header_size;
            layout.set_length(&mut output, size)?;
        }
        output[0] ^= flip;
        protection::seal(&self.keys[level], packet_number, header_size, &mut output).ok()?;
        Some(output)
    }
}

/// Reads the fuzzer's input a field at a time; an input that runs out ends the run.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let size = usize::from(self.byte()?) * 8 + usize::from(self.byte()? & 7);
        let (bytes, rest) = self.0.split_at_checked(size.min(self.0.len()))?;
        self.0 = rest;
        Some(bytes)
    }
}

fn run(data: &[u8]) -> Option<()> {
    let mut input = Input(data);
    let flags = input.byte()?;
    let version = if flags & 1 == 0 {
        Version::V1
    } else {
        Version::V2
    };
    let tls = if flags & 1 == 0 {
        base_quic::tls::Version::V1
    } else {
        base_quic::tls::Version::V2
    };
    let source = ConnectionId::new(&[1; 8])?;
    let original = ConnectionId::new(&[2; 8])?;
    let retry = (flags & 2 != 0).then(|| ConnectionId::new(&[5; 8]).unwrap());
    let parameters = TransportParameters {
        initial_source_connection_id: Some(source),
        max_idle_timeout: u64::from(flags >> 4) * 1000,
        ..TransportParameters::default()
    };
    let mut encoded = [0; 256];
    let size = parameters.encode(&mut encoded)?;
    let acceptor = Acceptor {
        parameters: encoded[..size].to_vec(),
    };
    let initial = QuicConnect::initial_keys(&Provider, tls, &original).ok()?;
    let mut client = Client {
        version,
        source,
        destination: original,
        keys: [initial.local, directional(21), directional(11)],
        next: [0; 3],
    };
    // The client's first Initial, with handshake data, from which the server starts.
    let first = client.packet(
        0,
        &[0x06, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'],
        0,
        0,
        true,
    )?;
    let Ok(Header::Long(header)) = Header::parse(&first, |_| None) else {
        unreachable!("the harness writes a long header");
    };
    let server_id = ConnectionId::new(&[3; 8])?;
    // Small windows, and a few streams of each kind, so that the fuzzer reaches their limits.
    let local = TransportParameters {
        initial_max_data: 8192,
        initial_max_stream_data_bidi_remote: 2048,
        initial_max_stream_data_uni: 2048,
        initial_max_streams_bidi: 4,
        initial_max_streams_uni: 4,
        ..TransportParameters::default()
    };
    let mut server =
        Connection::accept(&acceptor, &header, &local, server_id, retry, Duration::ZERO)
            .expect("the harness's Initial is of version 1 or 2, with short identifiers");
    let mut time = Duration::ZERO;
    let mut received = first.len() as u64;
    server.receive(OwnedBuffer::from(first), time);
    let mut sent = 0;
    let mut validated = retry.is_some();
    // With this flag, the harness completes the handshake first, so that the fuzzer starts at 1-RTT.
    if flags & 4 != 0 {
        client.destination = server_id;
        let finished = [0x06, 0x00, 0x03, b'f', b'i', b'n'];
        let datagram = client.packet(1, &finished, 0, 0, false)?;
        received += datagram.len() as u64;
        validated = true;
        server.receive(OwnedBuffer::from(datagram), time);
        assert!(server.is_handshake_confirmed());
    }
    let mut output = [0; DATAGRAM_SIZE];
    let mut reader = BufferList::new();
    loop {
        let op = input.byte()?;
        match op & 7 {
            0 => {
                let datagram = input.bytes()?.to_vec();
                received += datagram.len() as u64;
                server.receive(OwnedBuffer::from(datagram), time);
            }
            level @ 1..=3 => {
                let level = usize::from(level - 1);
                let (delta, flip) = (input.byte()? as i8, input.byte()?);
                if op & 8 != 0 {
                    client.destination = server_id;
                }
                let pad = level == 0 || op & 16 != 0;
                let Some(datagram) = client.packet(level, input.bytes()?, delta, flip, pad) else {
                    continue;
                };
                received += datagram.len() as u64;
                validated |= level == 1;
                server.receive(OwnedBuffer::from(datagram), time);
            }
            4 => {
                time += Duration::from_millis(u64::from(input.byte()?) * 10);
                server.on_deadline(time);
            }
            5 => {
                if let Some(deadline) = server.deadline() {
                    time = time.max(deadline);
                    server.on_deadline(time);
                }
            }
            6 => {
                let reason = input.bytes()?;
                server.close(VarInt::from_u32(u32::from(op >> 3)), reason, time);
            }
            _ if op & 8 != 0 => {
                // A read of one of the first four streams of each kind and initiator, or of every stream with something to read.
                let size_limit = usize::from(input.byte()?) * 16;
                if op & 16 != 0 {
                    let stream = StreamId::new(u64::from(op >> 5)).unwrap();
                    let _ = server.read(stream, &mut reader, size_limit);
                } else {
                    while let Some(stream) = server.readable() {
                        match server.read(stream, &mut reader, size_limit) {
                            Ok(_) | Err(ReadError::Reset(_)) => {}
                            Err(ReadError::Unknown) => panic!("a readable stream is unknown"),
                        }
                    }
                }
                reader.clear();
            }
            _ => server.ping(),
        }
        let closed = server.state() == State::Closed;
        while let Some(size) = server.send(&mut output, time) {
            assert!(size <= DATAGRAM_SIZE);
            assert!(!closed, "a closed connection sent");
            sent += size as u64;
            assert!(
                validated || sent <= 3 * received,
                "{sent} sent of {received} received"
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    run(data);
});
