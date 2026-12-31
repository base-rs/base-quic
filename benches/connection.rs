// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times a connection's steady state per 1-RTT packet, through [`base_quic::connection`]: a client writing a packet with a PING frame, which [`Connection::ping`] asks for; a server reading such packets and writing an ACK-only packet after every second, as RFC 9000 §13.2.2 suggests; and the client reading those ACK-only packets. Each is timed against the same packets written and read directly with [`base_quic::wire`], [`base_quic::frame`], [`base_quic::ack`] and [`base_quic::crypto`], so that the difference is what the connection adds.
//!
//! Both complete a handshake with the default provider, which negotiates its first suite, AES-256-GCM: the connections with each other, the direct endpoints by passing their CRYPTO data from one [`Crypto`] to the other. Run with `cargo bench -p base-quic --bench connection -- <case> <iterations>` to measure one case, for example under `perf stat -e instructions`; with no arguments every case runs and reports nanoseconds per packet. Reading cases read packets written before the timing starts, each copied into a pool's slot first, as the kernel would copy it into a pooled reader's.

use base_buffer::{OwnedBuffer, SlotPool};
use base_endpoint::tls::{Acceptor, Configuration, Connector, Identity, TrustStore};
use base_quic::ack::ReceivedPackets;
use base_quic::connection::{Connection, DATAGRAM_SIZE};
use base_quic::crypto::Crypto;
use base_quic::frame::{Frame, Frames, PacketKind};
use base_quic::protection::TAG_SIZE;
use base_quic::tls::{Level, QuicAccept, QuicConnect, QuicConnection, QuicSession};
use base_quic::transport_parameters::{Role, TransportParameters};
use base_quic::wire::{ConnectionId, Header, PacketNumber, ShortHeaderFields, Version};
use std::collections::VecDeque;
use std::hint::black_box;
use std::time::{Duration, Instant};

const TIME: Duration = Duration::from_secs(1);

type Peer = Connection<QuicConnection>;

/// A case's name, its count of packets, and what it does with each.
type Case<'a> = (&'a str, u64, &'a mut dyn FnMut(u64));

/// A client and a server of the default provider, the client trusting the server's self-signed certificate.
fn providers() -> (Connector, Acceptor) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let (certificate, key) = (generated.cert.pem(), generated.signing_key.serialize_pem());
    let identity = Identity::parse_pem(certificate.as_bytes(), key.as_bytes()).unwrap();
    let acceptor = Acceptor::new(&Configuration::new().with_identity(identity)).unwrap();
    let trust_store = TrustStore::parse_pem(certificate.as_bytes()).unwrap();
    let connector = Connector::new(&Configuration::new().with_trust_store(trust_store)).unwrap();
    (connector, acceptor)
}

/// A client and a server of the default provider that completed their handshake, and have nothing left to send.
fn established() -> (Peer, Peer) {
    let (connector, acceptor) = providers();
    let parameters = TransportParameters::default();
    let id = |byte| ConnectionId::new(&[byte; 8]).unwrap();
    let mut client = Connection::connect(
        &connector,
        "localhost",
        Version::V1,
        &parameters,
        id(1),
        id(2),
        TIME,
    )
    .unwrap();
    let mut first = flush(&mut client);
    let Ok(Header::Long(header)) = Header::parse(&first[0], |_| None) else {
        panic!("a long header");
    };
    let mut server =
        Connection::accept(&acceptor, &header, &parameters, id(3), None, TIME).unwrap();
    loop {
        for datagram in &first {
            server.receive(OwnedBuffer::from(datagram.clone()), TIME);
        }
        let answers = flush(&mut server);
        for datagram in &answers {
            client.receive(OwnedBuffer::from(datagram.clone()), TIME);
        }
        first = flush(&mut client);
        if first.is_empty() && answers.is_empty() {
            break;
        }
    }
    assert!(client.is_handshake_confirmed() && server.is_handshake_confirmed());
    (client, server)
}

/// `datagram` received into a slot of `pool`, as the kernel copies it into a pooled reader's slot: every reading case, the connection's and the direct one's, pays for the copy and the slot.
fn received(pool: &SlotPool, datagram: &[u8]) -> OwnedBuffer {
    let mut buffer = pool.try_acquire().expect("the case returned its slot");
    buffer.truncate(datagram.len());
    buffer.data_mut().copy_from_slice(datagram);
    buffer
}

fn flush(peer: &mut Peer) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut output = [0; DATAGRAM_SIZE];
    while let Some(size) = peer.send(&mut output, TIME) {
        datagrams.push(output[..size].to_vec());
    }
    datagrams
}

/// An endpoint that writes and reads 1-RTT packets directly: its keys, the packets it received, its next packet number and the largest the peer acknowledged.
struct Direct {
    crypto: Crypto<QuicConnection>,
    received: ReceivedPackets,
    next: u64,
    largest_acknowledged: Option<PacketNumber>,
}

impl Direct {
    /// A client and a server whose handshake completed and is confirmed, without packets: each takes the CRYPTO data the other writes, as it is written.
    fn pair() -> (Self, Self) {
        let (connector, acceptor) = providers();
        let version = base_quic::tls::Version::V1;
        let mut parameters = [0; 64];
        let size = TransportParameters::default()
            .encode(&mut parameters)
            .unwrap();
        let parameters = &parameters[..size];
        let identifier = [2; 8];
        let mut client = Crypto::new(
            Role::Client,
            connector.connect("localhost", version, parameters).unwrap(),
            connector.initial_keys(version, &identifier).unwrap(),
        );
        let mut server = Crypto::new(
            Role::Server,
            acceptor.accept(version, parameters).unwrap(),
            acceptor.initial_keys(version, &identifier).unwrap(),
        );
        // Each reads what the other wrote, in order, and writes after each piece, as a connection does after each packet: a session gives the next level's keys only when it writes, and a client could not open a Handshake packet before.
        let mut output = Vec::new();
        let mut written = VecDeque::new();
        let mut write =
            |crypto: &mut Crypto<QuicConnection>, to_server, written: &mut VecDeque<_>| {
                while let Some(data) = crypto.write_handshake(&mut output).unwrap() {
                    written.push_back((to_server, data, output.clone()));
                    output.clear();
                }
            };
        write(&mut client, true, &mut written);
        while let Some((to_server, data, bytes)) = written.pop_front() {
            let to = if to_server { &mut server } else { &mut client };
            to.receive_crypto(data.level, data.offset, &bytes).unwrap();
            write(to, !to_server, &mut written);
        }
        assert!(!client.session().is_handshaking() && server.is_confirmed());
        client.confirm_handshake();
        let direct = |crypto| Self {
            crypto,
            received: ReceivedPackets::new(),
            next: 0,
            largest_acknowledged: None,
        };
        (direct(client), direct(server))
    }

    /// Writes a 1-RTT packet with a PING frame, or with an ACK frame if `ack`, as a connection does: padded to the sample's end and sealed.
    #[inline(always)]
    fn write(&mut self, output: &mut [u8; DATAGRAM_SIZE], ack: bool) -> usize {
        let packet_number = PacketNumber::new(self.next).unwrap();
        let packet_number_size = packet_number.encoded_size(self.largest_acknowledged);
        let fields = ShortHeaderFields {
            destination: &[3; 8],
            spin: false,
            key_phase: false,
            packet_number_size,
            fixed_bit: true,
        };
        let header_size = fields.encode(output).unwrap();
        let mut at = header_size + packet_number_size;
        let payload_limit = DATAGRAM_SIZE - TAG_SIZE;
        let mut encoding = None;
        if ack {
            let written = self
                .received
                .encode_ack(&mut output[at..payload_limit], TIME, 3)
                .unwrap();
            at += written.size;
            encoding = Some(written);
        } else {
            at += Frame::Ping.encode(&mut output[at..payload_limit]).unwrap();
        }
        let sampled_end = header_size + 4;
        if at < sampled_end {
            output[at..sampled_end].fill(0);
            at = sampled_end;
        }
        let end = at + TAG_SIZE;
        self.crypto
            .seal(
                Level::OneRtt,
                packet_number,
                header_size,
                &mut output[..end],
            )
            .unwrap();
        self.next += 1;
        if let Some(encoding) = encoding {
            self.received.on_ack_sent(encoding);
        }
        end
    }

    /// Reads a 1-RTT packet as a connection does: opens it, reads its frames, taking an ACK frame's largest, and records it.
    #[inline(always)]
    fn read(&mut self, packet: &mut [u8]) {
        let Ok(Header::Short(header)) = Header::parse(packet, |_| Some(8)) else {
            panic!("a short header");
        };
        let offset = header.header_size();
        let opened = self
            .crypto
            .open(Level::OneRtt, self.received.largest(), offset, packet)
            .unwrap();
        let number = opened.header.packet_number();
        if self.received.is_duplicate(number) {
            return;
        }
        let mut ack_eliciting = false;
        for frame in Frames::new(opened.plaintext) {
            let frame = frame.unwrap();
            assert!(frame.is_allowed_in(PacketKind::OneRtt));
            ack_eliciting |= frame.is_ack_eliciting();
            if let Frame::Ack(ack) = frame {
                assert!(ack.largest() < self.next);
                let largest = PacketNumber::new(ack.largest()).unwrap();
                self.largest_acknowledged = self.largest_acknowledged.max(Some(largest));
                self.crypto.on_acknowledged(largest);
            }
        }
        self.received.insert(number, ack_eliciting, TIME);
    }
}

/// The nanoseconds each call of `operation` takes, over `iterations` calls; never inlined, so that a profiler can collect within it alone.
#[inline(never)]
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
    // Fewer than the 2²² packets after which a key would update, at half of AES-GCM's confidentiality limit.
    let iterations: u64 = arguments
        .get(1)
        .map_or(if benchmarking { 1_000_000 } else { 1000 }, |count| {
            count.parse().unwrap()
        });
    let selected = |name: &str| arguments.first().is_none_or(|case| case == name);
    let mut output = [0; DATAGRAM_SIZE];
    let mut outputs = [[0; DATAGRAM_SIZE]; 4];
    let [o0, o1, o2, o3] = &mut outputs;

    // Each case has its own pair: what one reads, its own peer wrote before the timing starts. A server reads a client's PING packets; a client reads the ACK-only packets its server wrote after every second of them.
    let (mut sender, _) = established();
    let (mut pinging, mut reader) = established();
    let (mut acknowledged, mut acknowledging) = established();
    let (mut pings, mut acks) = (Vec::new(), Vec::new());
    if selected("receive") {
        for _ in 0..iterations {
            pinging.ping();
            let size = pinging.send(&mut output, TIME).unwrap();
            pings.push(output[..size].to_vec());
        }
    }
    if selected("receive-ack") {
        for _ in 0..iterations {
            acknowledged.ping();
            let size = acknowledged.send(&mut output, TIME).unwrap();
            acknowledging.receive(OwnedBuffer::from(output[..size].to_vec()), TIME);
            while let Some(size) = acknowledging.send(&mut output, TIME) {
                acks.push(output[..size].to_vec());
            }
        }
    }
    // The direct endpoints, in pairs the same way.
    let (mut direct_sender, _) = Direct::pair();
    let (mut direct_pinging, mut direct_reader) = Direct::pair();
    let (mut direct_acknowledged, mut direct_acknowledging) = Direct::pair();
    let (mut direct_pings, mut direct_acks) = (Vec::new(), Vec::new());
    if selected("direct-receive") {
        for _ in 0..iterations {
            let size = direct_pinging.write(&mut output, false);
            direct_pings.push(output[..size].to_vec());
        }
    }
    if selected("direct-receive-ack") {
        for iteration in 0..iterations {
            let size = direct_acknowledged.write(&mut output, false);
            direct_acknowledging.read(&mut output[..size]);
            if iteration % 2 == 1 {
                let size = direct_acknowledging.write(&mut output, true);
                direct_acks.push(output[..size].to_vec());
            }
        }
    }
    let (ack_count, direct_ack_count) = (acks.len() as u64, direct_acks.len() as u64);
    let pool = SlotPool::new(4, 2048).unwrap();

    let cases: [Case; 6] = [
        ("send", iterations, &mut |_| {
            sender.ping();
            black_box(sender.send(o0, TIME).unwrap());
        }),
        ("direct-send", iterations, &mut |_| {
            black_box(direct_sender.write(o1, false));
        }),
        ("receive", iterations, &mut |iteration| {
            reader.receive(received(&pool, &pings[iteration as usize]), TIME);
            while let Some(size) = reader.send(o2, TIME) {
                black_box(size);
            }
        }),
        ("direct-receive", iterations, &mut |iteration| {
            direct_reader.read(received(&pool, &direct_pings[iteration as usize]).data_mut());
            if iteration % 2 == 1 {
                black_box(direct_reader.write(o3, true));
            }
        }),
        ("receive-ack", ack_count, &mut |iteration| {
            acknowledged.receive(received(&pool, &acks[iteration as usize]), TIME);
        }),
        ("direct-receive-ack", direct_ack_count, &mut |iteration| {
            direct_acknowledged.read(received(&pool, &direct_acks[iteration as usize]).data_mut());
        }),
    ];
    for (name, count, operation) in cases {
        if arguments.first().is_none_or(|case| case == name) {
            println!("{name}: {:.2} ns", time(count, operation));
        }
    }
    for peer in [&sender, &reader, &acknowledged] {
        assert!(peer.error().is_none());
    }
}
