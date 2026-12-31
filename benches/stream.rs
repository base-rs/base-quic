// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Times receiving stream data per chunk, a STREAM frame, and the application reading it as it arrives.
//!
//! - `connection`: a server's connection receives the 1-RTT packets a quinn client wrote, each carrying a chunk of about 1,150 bytes of one unidirectional stream; after each, the application reads what is readable into a list, which it then drops, and the connection writes what it has to send: its ACKs and limits.
//! - `quinn`: a quinn server does the same with the same kind of packets, from a quinn client of the same configuration, reading through quinn's chunks.
//! - `streams`, `streams-out-of-order` and `streams-small`: [`Streams`] alone takes STREAM frames of 1,150 bytes in order, of 1,150 bytes with each pair swapped, and of 100 bytes in order, and the application reads them, sending each limit as it is queued: what the connection adds is the difference.
//! - `streams-scattered`: the same with frames of 1,150 bytes in each run of 256 taken in the order of their indices' bits reversed, so that up to 255 pieces wait, and each lands among them rather than after them.
//!
//! Every case receives each datagram as its driver would: base-quic's into a pool's slot, as the kernel copies it into a pooled reader's, and quinn's into a `BytesMut` of its own, as quinn's endpoint driver does. The quinn clients write before the timing starts, with windows far larger than what they send, so that nothing waits for the receiver; the datagrams the receivers write are dropped. Run with `cargo bench -p base-quic --bench stream -- <case> <iterations> [recorded]` to measure one case on `iterations` chunks of `recorded` written, for example under callgrind or DHAT, which then differ only in the chunks timed; with no arguments every case runs and reports nanoseconds per chunk.

use base_buffer::{BufferList, OwnedBuffer, SlotPool};
use base_endpoint::tls::{Acceptor, Configuration, Identity};
use base_quic::connection::{Connection, DATAGRAM_SIZE};
use base_quic::frame::StreamFrame;
use base_quic::stream::Streams;
use base_quic::tls::QuicConnection;
use base_quic::transport_parameters::{Role, TransportParameters};
use base_quic::wire::{ConnectionId, Header};
use bytes::BytesMut;
use quinn_proto::congestion::NewRenoConfig;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, ServerConfig,
    TransportConfig, VarInt,
};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject};
use rustls::version::TLS13;
use std::hint::black_box;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TIME: Duration = Duration::from_secs(1);
const ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4433);
/// Windows that nothing here reaches: 1 TiB.
const WINDOW: u64 = 1 << 40;
const CHUNK_SIZE: usize = 1150;
const SMALL_CHUNK_SIZE: usize = 100;

type Peer = Connection<QuicConnection>;

/// A case's name, its count of chunks, and what it does with each.
type Case<'a> = (&'a str, u64, &'a mut dyn FnMut(u64));

/// A certificate for `localhost`, and its key, in PEM.
fn certificate() -> (String, String) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    (generated.cert.pem(), generated.signing_key.serialize_pem())
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// A transport that sends without waiting: windows of [`WINDOW`], and no path MTU discovery, so that every datagram is 1,200 bytes.
fn transport() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    let mut congestion = NewRenoConfig::default();
    congestion.initial_window(WINDOW);
    transport
        .congestion_controller_factory(Arc::new(congestion))
        .send_window(WINDOW)
        .stream_receive_window(VarInt::from_u64(WINDOW).unwrap())
        .receive_window(VarInt::from_u64(WINDOW).unwrap())
        .mtu_discovery_config(None);
    Arc::new(transport)
}

fn quinn_client_config(certificate: &str) -> ClientConfig {
    let der = CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    client.transport_config(transport());
    client
}

fn quinn_server_config(certificate: &str, key: &str) -> ServerConfig {
    let der = CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap();
    let key = PrivatePkcs8KeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], PrivateKeyDer::from(key))
        .unwrap();
    let mut server =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(config).unwrap()));
    server.transport_config(transport());
    server
}

/// A quinn endpoint with at most one connection, receiving each datagram into a `BytesMut` of its own, as quinn's driver does.
struct Quinn {
    endpoint: Endpoint,
    connection: Option<(ConnectionHandle, quinn_proto::Connection)>,
    epoch: Instant,
    output: Vec<u8>,
    /// The stream it receives on, once accepted.
    stream: Option<quinn_proto::StreamId>,
}

impl Quinn {
    fn new(server: Option<ServerConfig>, epoch: Instant) -> Self {
        Self {
            endpoint: Endpoint::new(
                Arc::new(EndpointConfig::default()),
                server.map(Arc::new),
                false,
                Some([7; 32]),
            ),
            connection: None,
            epoch,
            output: Vec::new(),
            stream: None,
        }
    }

    fn connection(&mut self) -> &mut quinn_proto::Connection {
        &mut self.connection.as_mut().unwrap().1
    }

    fn receive(&mut self, datagram: &[u8], time: Duration) {
        let now = self.epoch + time;
        self.output.clear();
        match self.endpoint.handle(
            now,
            ADDRESS,
            None,
            None,
            BytesMut::from(datagram),
            &mut self.output,
        ) {
            Some(DatagramEvent::ConnectionEvent(_, event)) => self.connection().handle_event(event),
            Some(DatagramEvent::NewConnection(incoming)) => {
                let accepted = self.endpoint.accept(incoming, now, &mut self.output, None);
                self.connection = Some(accepted.unwrap());
            }
            Some(DatagramEvent::Response(_)) | None => {}
        }
    }

    /// Takes the connection's events, and reads everything its stream has.
    fn read(&mut self) {
        let Some((handle, connection)) = &mut self.connection else {
            return;
        };
        while let Some(event) = connection.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(*handle, event) {
                connection.handle_event(event);
            }
        }
        while let Some(event) = connection.poll() {
            black_box(event);
        }
        if self.stream.is_none() {
            self.stream = connection.streams().accept(Dir::Uni);
        }
        if let Some(stream) = self.stream {
            let mut stream = connection.recv_stream(stream);
            let mut chunks = stream.read(true).unwrap();
            while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                black_box(chunk);
            }
            let _ = chunks.finalize();
        }
    }

    /// Writes what the connection has to send, into `datagrams` if given.
    fn send(&mut self, time: Duration, mut datagrams: Option<&mut Vec<Vec<u8>>>) {
        let now = self.epoch + time;
        let Some((_, connection)) = &mut self.connection else {
            return;
        };
        self.output.clear();
        while let Some(transmit) = connection.poll_transmit(now, 1, &mut self.output) {
            if let Some(datagrams) = datagrams.as_deref_mut() {
                datagrams.push(self.output[..transmit.size].to_vec());
            }
            self.output.clear();
        }
    }
}

/// A server that a quinn client sends to.
trait Receiver {
    fn receive(&mut self, datagram: &[u8], time: Duration);
    /// The datagrams it has to send now.
    fn flush(&mut self, time: Duration) -> Vec<Vec<u8>>;
}

/// base-quic's server, accepting its connection from the client's first datagram.
struct Ours {
    acceptor: Acceptor,
    connection: Option<Peer>,
}

impl Ours {
    fn new(certificate: &str, key: &str) -> Self {
        let identity = Identity::parse_pem(certificate.as_bytes(), key.as_bytes()).unwrap();
        Self {
            acceptor: Acceptor::new(&Configuration::new().with_identity(identity)).unwrap(),
            connection: None,
        }
    }

    fn connection(&mut self) -> &mut Peer {
        self.connection.as_mut().unwrap()
    }
}

impl Receiver for Ours {
    fn receive(&mut self, datagram: &[u8], time: Duration) {
        if self.connection.is_none() {
            let Ok(Header::Long(header)) = Header::parse(datagram, |_| None) else {
                panic!("a long header");
            };
            let parameters = TransportParameters {
                initial_max_data: WINDOW,
                initial_max_stream_data_uni: WINDOW,
                initial_max_streams_uni: 4,
                max_idle_timeout: 600_000,
                ..TransportParameters::default()
            };
            let id = ConnectionId::new(&[3; 8]).unwrap();
            self.connection = Some(
                Connection::accept(&self.acceptor, &header, &parameters, id, None, time).unwrap(),
            );
        }
        self.connection()
            .receive(OwnedBuffer::from(datagram.to_vec()), time);
    }

    fn flush(&mut self, time: Duration) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        let mut output = [0; DATAGRAM_SIZE];
        while let Some(size) = self.connection().send(&mut output, time) {
            datagrams.push(output[..size].to_vec());
        }
        datagrams
    }
}

impl Receiver for Quinn {
    fn receive(&mut self, datagram: &[u8], time: Duration) {
        Quinn::receive(self, datagram, time);
    }

    fn flush(&mut self, time: Duration) -> Vec<Vec<u8>> {
        self.read();
        let mut datagrams = Vec::new();
        self.send(time, Some(&mut datagrams));
        datagrams
    }
}

/// Completes a handshake between a quinn client and `server`, then has the client write `count` datagrams of data on a unidirectional stream, which it returns unsent, with the time it wrote the last.
fn record(certificate: &str, server: &mut dyn Receiver, count: usize) -> (Vec<Vec<u8>>, Duration) {
    let epoch = Instant::now();
    let mut client = Quinn::new(None, epoch);
    let (handle, connection) = client
        .endpoint
        .connect(
            epoch + TIME,
            quinn_client_config(certificate),
            ADDRESS,
            "localhost",
        )
        .unwrap();
    client.connection = Some((handle, connection));
    let mut time = TIME;
    for _ in 0..20 {
        let mut datagrams = Vec::new();
        client.read();
        client.send(time, Some(&mut datagrams));
        for datagram in &datagrams {
            server.receive(datagram, time);
        }
        let answers = server.flush(time);
        for datagram in &answers {
            client.receive(datagram, time);
        }
        time += Duration::from_millis(1);
    }
    assert!(!client.connection().is_handshaking());
    let stream = client.connection().streams().open(Dir::Uni).unwrap();
    // More than the datagrams carry, since each carries a little more than a chunk.
    let data = vec![0x5a; (count + 16) * CHUNK_SIZE * 2];
    let mut written = 0;
    let mut datagrams = Vec::with_capacity(count);
    while datagrams.len() < count {
        let mut send = client.connection().send_stream(stream);
        if written < data.len() {
            written += send.write(&data[written..]).unwrap();
        }
        client.send(time, Some(&mut datagrams));
        // Past the pacer's burst.
        time += Duration::from_millis(1);
    }
    datagrams.truncate(count);
    (datagrams, time)
}

/// `datagram` received into a slot of `pool`, as the kernel copies it into a pooled reader's slot.
fn received(pool: &SlotPool, datagram: &[u8]) -> OwnedBuffer {
    let mut buffer = pool.try_acquire().expect("the case returned its slot");
    buffer.truncate(datagram.len());
    buffer.data_mut().copy_from_slice(datagram);
    buffer
}

/// A server's streams, which the client opens, with windows of [`WINDOW`].
fn streams() -> Streams {
    Streams::new(
        Role::Server,
        &TransportParameters {
            initial_max_data: WINDOW,
            initial_max_stream_data_uni: WINDOW,
            initial_max_streams_uni: 4,
            ..TransportParameters::default()
        },
    )
}

/// Gives `streams` chunk `index` of `size` bytes of stream 2, from a datagram received into a slot of `pool` after three bytes of header, has the application read what is readable, and sends any limit queued.
fn chunk(
    streams: &mut Streams,
    pool: &SlotPool,
    data: &[u8],
    index: u64,
    size: usize,
    reader: &mut BufferList,
) {
    let offset = index * size as u64;
    let mut datagram = pool.try_acquire().expect("the case returned its slot");
    datagram.truncate(3 + size);
    datagram.data_mut()[3..].copy_from_slice(&data[..size]);
    let datagram = datagram.share();
    let frame = StreamFrame {
        stream_id: 2,
        offset,
        data: &datagram[3..],
        fin: false,
    };
    streams.receive_stream(&frame, &datagram).unwrap();
    drop(datagram);
    while let Some(stream) = streams.readable() {
        black_box(streams.read(stream, reader, usize::MAX).unwrap());
        reader.clear();
    }
    if streams.has_credit_to_send() {
        let data_limit = black_box(streams.data_limit_to_send()).is_some();
        let count = streams.stream_limits_to_send().map(black_box).count();
        streams.on_credit_sent(data_limit, count);
    }
}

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
    let iterations: u64 = arguments
        .get(1)
        .map_or(if benchmarking { 100_000 } else { 100 }, |count| {
            count.parse().unwrap()
        });
    let recorded: u64 = arguments
        .get(2)
        .map_or(iterations, |count| count.parse().unwrap());
    assert!(iterations <= recorded);
    let selected = |name: &str| arguments.first().is_none_or(|case| case == name);
    let (certificate, key) = certificate();
    let pool = SlotPool::new(64, 2048).unwrap();

    let mut ours = Ours::new(&certificate, &key);
    let (ours_datagrams, ours_time) = if selected("connection") {
        record(&certificate, &mut ours, recorded as usize)
    } else {
        (Vec::new(), TIME)
    };
    let mut quinn = Quinn::new(
        Some(quinn_server_config(&certificate, &key)),
        Instant::now(),
    );
    let (quinn_datagrams, quinn_time) = if selected("quinn") {
        record(&certificate, &mut quinn, recorded as usize)
    } else {
        (Vec::new(), TIME)
    };
    let data = vec![0x5a; CHUNK_SIZE];
    let mut output = [0; DATAGRAM_SIZE];
    let (mut in_order, mut out_of_order, mut small, mut scattered) =
        (streams(), streams(), streams(), streams());
    let mut readers = [(); 5].map(|()| BufferList::new());
    let [r0, r1, r2, r3, r4] = &mut readers;
    // Enough slots for every piece waiting to keep its datagram's.
    let deep_pool = SlotPool::new(512, 2048).unwrap();

    let cases: [Case; 6] = [
        ("connection", iterations, &mut |iteration| {
            let connection = ours.connection.as_mut().unwrap();
            connection.receive(
                received(&pool, &ours_datagrams[iteration as usize]),
                ours_time,
            );
            while let Some(stream) = connection.readable() {
                black_box(connection.read(stream, r0, usize::MAX).unwrap());
                r0.clear();
            }
            while let Some(size) = connection.send(&mut output, ours_time) {
                black_box(size);
            }
        }),
        ("quinn", iterations, &mut |iteration| {
            quinn.receive(&quinn_datagrams[iteration as usize], quinn_time);
            quinn.read();
            quinn.send(quinn_time, None);
        }),
        ("streams", iterations, &mut |iteration| {
            chunk(&mut in_order, &pool, &data, iteration, CHUNK_SIZE, r1);
        }),
        ("streams-out-of-order", iterations, &mut |iteration| {
            chunk(
                &mut out_of_order,
                &pool,
                &data,
                iteration ^ 1,
                CHUNK_SIZE,
                r2,
            );
        }),
        ("streams-small", iterations, &mut |iteration| {
            chunk(&mut small, &pool, &data, iteration, SMALL_CHUNK_SIZE, r3);
        }),
        ("streams-scattered", iterations, &mut |iteration| {
            let index = iteration & !0xff | u64::from((iteration as u8).reverse_bits());
            chunk(&mut scattered, &deep_pool, &data, index, CHUNK_SIZE, r4);
        }),
    ];
    for (name, count, operation) in cases {
        if selected(name) {
            let nanoseconds = time(count, operation);
            println!("{name}: {nanoseconds:.1} ns per chunk, {count} chunks");
        }
    }
}
