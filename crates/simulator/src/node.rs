// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The nodes a simulation runs: base-quic's client and server, and quinn's endpoint as either.

use crate::random::Random;
use crate::simulation::Node;
use base_buffer::{BufferList, OwnedBuffer, SlotPool};
use base_endpoint::tls::{Acceptor, Connector};
use base_quic::connection::{Connection, DATAGRAM_SIZE, State};
use base_quic::endpoint::{AddressValidation, Endpoint, Handle, Received, Timestamp};
use base_quic::retry::RetryTokens;
use base_quic::stream::{ReadError, StreamId};
use base_quic::tls::QuicConnection;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::{
    Codepoint, ConnectionId, ConnectionIdCodec, ConnectionIdGenerator, IssueError, RandomSource,
    RoutingConfiguration, ServerId, Version,
};
use bytes::BytesMut;
use quinn_proto::{ConnectionHandle, DatagramEvent, EndpointConfig, Event, TimeSource};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// A connection of base-quic's, over base-endpoint's rustls provider.
pub type BaseConnection = Connection<QuicConnection>;

/// The size of the identifiers base-quic's clients choose, for themselves and for their first Initial's destination.
pub const CLIENT_ID_SIZE: usize = 8;

/// How long base-quic's servers accept the Retry tokens they issue.
pub const RETRY_TOKEN_LIFETIME: Duration = Duration::from_secs(10);

/// A client of base-quic's, with one connection.
pub struct Client {
    /// The connection.
    pub connection: BaseConnection,
    connector: Connector,
    server: SocketAddr,
    pool: SlotPool,
}

impl Client {
    /// A client connecting at `time` to the server at `server` with `connector`, in `version`, sending `parameters`, its identifiers from `random`.
    ///
    /// # Errors
    ///
    /// [`Connection::connect`]'s.
    pub fn new(
        connector: Connector,
        server: SocketAddr,
        version: Version,
        parameters: &TransportParameters,
        random: &mut Random,
        time: Duration,
    ) -> io::Result<Self> {
        let connection = Connection::connect(
            &connector,
            crate::credentials::SERVER_NAME,
            version,
            parameters,
            random_id(random),
            random_id(random),
            time,
        )?;
        Ok(Self {
            connection,
            connector,
            server,
            pool: receive_pool(),
        })
    }
}

/// The slots of a node's pool that its datagrams are received into, as a pooled reader's.
pub const RECEIVE_SLOT_COUNT: usize = 64;

/// The size of each, the maximum UDP payload the driver's reader will take at first.
pub const RECEIVE_SLOT_SIZE: usize = 2048;

fn receive_pool() -> SlotPool {
    SlotPool::new(RECEIVE_SLOT_COUNT, RECEIVE_SLOT_SIZE).expect("a pool of 64 slots of 2 KiB")
}

/// `datagram` received into a slot of `pool`, as the kernel copies it into a pooled reader's, or into a buffer of its own when the application holds every slot, as a driver that grows its pool would.
fn received(pool: &SlotPool, datagram: &[u8]) -> OwnedBuffer {
    let Some(mut buffer) = pool.try_acquire() else {
        return OwnedBuffer::from(datagram.to_vec());
    };
    buffer.truncate(datagram.len());
    buffer.data_mut().copy_from_slice(datagram);
    buffer
}

/// An identifier of [`CLIENT_ID_SIZE`] bytes from `random`.
fn random_id(random: &mut Random) -> ConnectionId {
    let mut bytes = [0; CLIENT_ID_SIZE];
    random.fill(&mut bytes);
    ConnectionId::new(&bytes).expect("8 bytes are an identifier")
}

impl Node for Client {
    fn receive(&mut self, _: SocketAddr, datagram: &mut [u8], time: Duration) {
        let retried = self
            .connection
            .receive_retry(&self.connector, datagram)
            .expect("rustls over aws-lc-rs computes Retry tags and Initial keys");
        if !retried {
            self.connection
                .receive(received(&self.pool, datagram), time);
        }
    }

    fn send(&mut self, output: &mut [u8], time: Duration) -> Option<(SocketAddr, usize)> {
        let size = self.connection.send(output, time)?;
        Some((self.server, size))
    }

    fn deadline(&mut self) -> Option<Duration> {
        self.connection.deadline()
    }

    fn on_deadline(&mut self, time: Duration) {
        self.connection.on_deadline(time);
    }
}

/// A connection a server accepted, while its endpoint routes to it.
struct Accepted {
    handle: Handle,
    connection: Box<BaseConnection>,
    address: SocketAddr,
    /// Its place among the connections the server accepted, from 0.
    serial: usize,
}

/// What an application reading a stream as soon as it could saw of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRecord {
    /// The bytes read.
    pub size: u64,
    /// Their FNV-1a hash, in order.
    pub hash: u64,
    /// Whether it read the stream's end.
    pub fin: bool,
    /// The application error code the peer reset it with, if it read a reset.
    pub reset: Option<u64>,
}

impl Default for StreamRecord {
    fn default() -> Self {
        Self {
            size: 0,
            hash: FNV_OFFSET_BASIS,
            fin: false,
            reset: None,
        }
    }
}

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

impl StreamRecord {
    /// The record of a stream that carried `bytes` and ended.
    pub fn of(bytes: &[u8]) -> Self {
        let mut record = Self::default();
        record.add(bytes);
        record.fin = true;
        record
    }

    fn add(&mut self, bytes: &[u8]) {
        self.size += bytes.len() as u64;
        for &byte in bytes {
            self.hash = (self.hash ^ u64::from(byte)).wrapping_mul(FNV_PRIME);
        }
    }
}

/// A server of base-quic's: its endpoint and the connections it accepted.
pub struct Server {
    /// The endpoint.
    pub endpoint: Endpoint<Acceptor, Random>,
    /// The connections the endpoint routes to, at their handles' indexes.
    connections: Vec<Option<Accepted>>,
    /// The connections that closed, which the endpoint no longer routes to, in the order they closed.
    pub closed: Vec<Box<BaseConnection>>,
    /// The answers the endpoint wrote, waiting to be sent, and buffers for more.
    answers: VecDeque<(SocketAddr, Vec<u8>)>,
    free: Vec<Vec<u8>>,
    output: Box<[u8; DATAGRAM_SIZE]>,
    /// The wall-clock time at simulated time zero: when the generator's first tick starts, so that it issues from the start.
    system_start: Duration,
    /// The index of the connection to ask to send first, so that every connection gets its turn.
    next: usize,
    /// The datagrams the endpoint dropped.
    pub dropped_count: u64,
    pool: SlotPool,
    /// What the server read of each stream, by the connection's place among those it accepted, and the stream.
    pub read: BTreeMap<(usize, StreamId), StreamRecord>,
    reader: BufferList,
    accepted_count: usize,
}

impl Server {
    /// A server with `acceptor`, sending `parameters` and validating addresses as `validation` says, its identifiers, keys and tokens from `random`. Its identifiers are of Base's default configuration, encrypted under codepoint 1 with a key from `random`, for server 1.
    ///
    /// # Errors
    ///
    /// [`Endpoint::new`]'s, for parameters a connection refuses.
    pub fn new(
        acceptor: Acceptor,
        parameters: TransportParameters,
        validation: AddressValidation,
        mut random: Random,
    ) -> io::Result<Self> {
        let tokens = RetryTokens::new(acceptor, &mut random, RETRY_TOKEN_LIFETIME)
            .expect("rustls over aws-lc-rs runs QUIC");
        let mut key = [0; 16];
        random.fill(&mut key);
        let codepoint = Codepoint::new(1).expect("1 is a codepoint");
        let codec = ConnectionIdCodec::new(RoutingConfiguration::encrypted(codepoint, key))
            .expect("Base's default configuration is valid");
        let server_id = ServerId::new(&[0, 0, 1]).expect("3 bytes are a server identifier");
        let mut generator =
            ConnectionIdGenerator::new(codec, server_id, ConnectionIdGenerator::EPOCH, &mut random)
                .expect("a generator of Base's default configuration starts at its epoch");
        let system_start = match generator.issue(&[], ConnectionIdGenerator::EPOCH, &mut random) {
            Err(IssueError::NotBefore(start)) => start,
            other => unreachable!("a new generator waits for its first tick, not {other:?}"),
        };
        let endpoint = Endpoint::new(tokens, generator, random, parameters, validation, &[])?;
        Ok(Self {
            endpoint,
            connections: Vec::new(),
            closed: Vec::new(),
            answers: VecDeque::new(),
            free: Vec::new(),
            output: Box::new([0; DATAGRAM_SIZE]),
            system_start,
            next: 0,
            dropped_count: 0,
            pool: receive_pool(),
            read: BTreeMap::new(),
            reader: BufferList::new(),
            accepted_count: 0,
        })
    }

    /// The connections the endpoint routes to, in the order of their handles.
    pub fn connections(&self) -> impl Iterator<Item = &BaseConnection> {
        self.connections
            .iter()
            .flatten()
            .map(|accepted| &*accepted.connection)
    }

    /// Simulated `time` on both of the endpoint's clocks.
    fn timestamp(&self, time: Duration) -> Timestamp {
        Timestamp {
            monotonic: time,
            system: self.system_start + time,
        }
    }

    /// Removes the connections that closed from the endpoint, keeping them in [`closed`](Self::closed).
    fn reap(&mut self) {
        for slot in &mut self.connections {
            if slot
                .as_ref()
                .is_some_and(|accepted| accepted.connection.state() == State::Closed)
                && let Some(accepted) = slot.take()
            {
                self.endpoint.remove(accepted.handle);
                self.closed.push(accepted.connection);
            }
        }
    }

    /// Reads every stream with something to read, as an application that reads as soon as it can, which gives the peers their windows back before the connections send.
    fn read_streams(&mut self) {
        for accepted in self.connections.iter_mut().flatten() {
            while let Some(stream) = accepted.connection.readable() {
                let record = self.read.entry((accepted.serial, stream)).or_default();
                match accepted
                    .connection
                    .read(stream, &mut self.reader, usize::MAX)
                {
                    Ok(read) => {
                        for segment in self.reader.segments() {
                            record.add(segment);
                        }
                        record.fin = read.fin;
                    }
                    Err(ReadError::Reset(code)) => record.reset = Some(code),
                    Err(ReadError::Unknown) => {
                        unreachable!("a stream the connection gives as readable is one it reads")
                    }
                }
                self.reader.clear();
            }
        }
    }
}

impl Node for Server {
    fn receive(&mut self, from: SocketAddr, datagram: &mut [u8], time: Duration) {
        let timestamp = self.timestamp(time);
        let mut datagram = received(&self.pool, datagram);
        match self
            .endpoint
            .receive(datagram.data_mut(), from, timestamp, &mut self.output)
        {
            Received::Connection(handle) => {
                let accepted = self.connections[handle.index()].as_mut().expect(
                    "the endpoint routes only to connections it accepted and still routes to",
                );
                accepted.connection.receive(datagram, time);
            }
            Received::Accepted(handle, connection) => {
                let index = handle.index();
                if self.connections.len() <= index {
                    self.connections.resize_with(index + 1, || None);
                }
                self.connections[index] = Some(Accepted {
                    handle,
                    connection,
                    address: from,
                    serial: self.accepted_count,
                });
                self.accepted_count += 1;
            }
            Received::Answer(range) => {
                let mut answer = self.free.pop().unwrap_or_default();
                answer.clear();
                answer.extend_from_slice(&self.output[range]);
                self.answers.push_back((from, answer));
            }
            Received::Dropped => self.dropped_count += 1,
        }
    }

    fn send(&mut self, output: &mut [u8], time: Duration) -> Option<(SocketAddr, usize)> {
        if let Some((to, answer)) = self.answers.pop_front() {
            output[..answer.len()].copy_from_slice(&answer);
            let size = answer.len();
            self.free.push(answer);
            return Some((to, size));
        }
        self.read_streams();
        let count = self.connections.len();
        for offset in 0..count {
            let index = (self.next + offset) % count;
            if let Some(accepted) = &mut self.connections[index]
                && let Some(size) = accepted.connection.send(output, time)
            {
                self.next = index + 1;
                return Some((accepted.address, size));
            }
        }
        None
    }

    /// The earliest of the connections' deadlines, after removing those that closed, which the simulation asks for at every step, so that a connection is removed whatever closed it: its deadline, a datagram, or sending, which closes it when its keys may seal no more.
    fn deadline(&mut self) -> Option<Duration> {
        self.reap();
        self.connections().filter_map(Connection::deadline).min()
    }

    fn on_deadline(&mut self, time: Duration) {
        for accepted in self.connections.iter_mut().flatten() {
            if accepted
                .connection
                .deadline()
                .is_some_and(|deadline| deadline <= time)
            {
                accepted.connection.on_deadline(time);
            }
        }
    }
}

/// One of a quinn endpoint's connections, and the events it gave.
pub struct QuinnConnection {
    /// The connection.
    pub connection: quinn_proto::Connection,
    /// Every event it gave, in order.
    pub events: Vec<Event>,
    handle: ConnectionHandle,
    /// Data to send on the streams it opened, written as fast as quinn's windows let it.
    outgoing: Vec<Outgoing>,
}

/// Data for quinn to send on a stream, of which it took `written` bytes, ending the stream once all are written.
struct Outgoing {
    stream: quinn_proto::StreamId,
    data: Vec<u8>,
    written: usize,
}

impl QuinnConnection {
    /// Opens a stream, bidirectional or not, to send `data` on and end; `None` if the peer allows no more.
    pub fn send_on(&mut self, bidirectional: bool, data: Vec<u8>) -> Option<quinn_proto::StreamId> {
        let direction = if bidirectional {
            quinn_proto::Dir::Bi
        } else {
            quinn_proto::Dir::Uni
        };
        let stream = self.connection.streams().open(direction)?;
        self.outgoing.push(Outgoing {
            stream,
            data,
            written: 0,
        });
        Some(stream)
    }

    /// Resets `stream`, one it opened, with application error code `code`, sending none of its data that quinn has not taken.
    pub fn reset(&mut self, stream: quinn_proto::StreamId, code: u32) {
        self.outgoing.retain(|outgoing| outgoing.stream != stream);
        self.connection
            .send_stream(stream)
            .reset(quinn_proto::VarInt::from_u32(code))
            .expect("a stream quinn opened, not yet reset");
    }

    /// Whether quinn took every byte to send, and every end.
    pub fn has_written_everything(&self) -> bool {
        self.outgoing.is_empty()
    }

    /// Gives quinn what it will take of the data to send, ending the streams that are done.
    fn write(&mut self) {
        self.outgoing.retain_mut(|outgoing| {
            let mut stream = self.connection.send_stream(outgoing.stream);
            while outgoing.written < outgoing.data.len() {
                match stream.write(&outgoing.data[outgoing.written..]) {
                    Ok(size) => outgoing.written += size,
                    Err(error) => {
                        // A stream quinn opened, neither stopped nor reset, waits only for the peer's window.
                        assert_eq!(error, quinn_proto::WriteError::Blocked);
                        return true;
                    }
                }
            }
            stream
                .finish()
                .expect("a stream quinn opened, not yet finished");
            false
        });
    }

    /// Whether it gave [`Event::Connected`].
    pub fn is_connected(&self) -> bool {
        self.events
            .iter()
            .any(|event| matches!(event, Event::Connected))
    }

    /// Why it was lost, if it gave [`Event::ConnectionLost`].
    pub fn lost(&self) -> Option<&quinn_proto::ConnectionError> {
        self.events.iter().find_map(|event| match event {
            Event::ConnectionLost { reason } => Some(reason),
            _ => None,
        })
    }
}

/// A quinn endpoint, as a client, a server or both, with its connections. Its monotonic clock is an [`Instant`] it takes when made, plus the simulated time, and the wall clock its tokens read is [`SYSTEM_START`] after the Unix epoch, plus the simulated time.
pub struct Quinn {
    /// The endpoint.
    pub endpoint: quinn_proto::Endpoint,
    /// Its connections that have not drained, in the order they started, whose handles the endpoint routes to.
    pub connections: Vec<QuinnConnection>,
    /// Its connections that drained, in the order they drained, whose handles the endpoint may give new connections.
    pub drained: Vec<QuinnConnection>,
    /// Whether, as a server, it answers an Initial packet that carries no Retry token with a Retry.
    pub retry: bool,
    epoch: Instant,
    system: Arc<SimulatedSystemTime>,
    /// The sequence a client's first destination identifiers come from.
    random: Random,
    answers: VecDeque<(SocketAddr, Vec<u8>)>,
    buffer: Vec<u8>,
    /// The index of the connection to ask to send first, so that every connection gets its turn.
    next: usize,
}

/// The size of the identifiers quinn's endpoints issue, its default.
pub const QUINN_ID_SIZE: usize = 8;

/// The size of the destination identifier of a quinn client's first Initial packet, its default.
pub const QUINN_ORIGINAL_DESTINATION_SIZE: usize = 20;

/// Identifiers of `SIZE` bytes from a sequence of the seed's, for quinn, whose own come from the thread's random source, and would choose which path base-quic's server takes for a Retry, as a destination identifier it may decode.
///
/// Unlike quinn's default, which hashes part of each identifier with a key, it accepts any identifier as one it might have issued, so quinn answers a short header of an identifier it does not know with a stateless reset, where it would drop one that fails the hash.
struct SeededIds<const SIZE: usize>(Random);

impl<const SIZE: usize> SeededIds<SIZE> {
    fn next(&mut self) -> quinn_proto::ConnectionId {
        let mut bytes = [0; SIZE];
        self.0.fill(&mut bytes);
        quinn_proto::ConnectionId::new(&bytes)
    }
}

impl quinn_proto::ConnectionIdGenerator for SeededIds<QUINN_ID_SIZE> {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        self.next()
    }

    fn cid_len(&self) -> usize {
        QUINN_ID_SIZE
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

impl Quinn {
    /// An endpoint, a server with `server` if it is `Some`, its random choices and its identifiers from `random`.
    pub fn new(server: Option<quinn_proto::ServerConfig>, random: &mut Random) -> Self {
        let mut seed = [0; 32];
        random.fill(&mut seed);
        let ids = Mutex::new(random.fork());
        let mut configuration = EndpointConfig::default();
        configuration.cid_generator(move || {
            let mut ids = ids.lock().unwrap_or_else(PoisonError::into_inner);
            Box::new(SeededIds::<QUINN_ID_SIZE>(ids.fork()))
        });
        let system = Arc::new(SimulatedSystemTime(AtomicU64::new(0)));
        let server = server.map(|mut server| {
            server.time_source(Arc::clone(&system) as Arc<dyn TimeSource>);
            Arc::new(server)
        });
        // Without MTU discovery, so that every datagram is at most quinn's initial MTU, 1200 bytes.
        let allow_mtu_discovery = false;
        let endpoint = quinn_proto::Endpoint::new(
            Arc::new(configuration),
            server,
            allow_mtu_discovery,
            Some(seed),
        );
        Self {
            endpoint,
            connections: Vec::new(),
            drained: Vec::new(),
            retry: false,
            epoch: Instant::now(),
            system,
            random: random.fork(),
            answers: VecDeque::new(),
            buffer: Vec::new(),
            next: 0,
        }
    }

    /// Starts a connection at `time` to the server at `server` with `client`, whose first destination identifiers come from the endpoint's random sequence.
    ///
    /// # Errors
    ///
    /// quinn's, if it cannot start the connection.
    pub fn connect(
        &mut self,
        mut client: quinn_proto::ClientConfig,
        server: SocketAddr,
        time: Duration,
    ) -> Result<(), quinn_proto::ConnectError> {
        let ids = Mutex::new(SeededIds::<QUINN_ORIGINAL_DESTINATION_SIZE>(
            self.random.fork(),
        ));
        client.initial_dst_cid_provider(Arc::new(move || {
            ids.lock().unwrap_or_else(PoisonError::into_inner).next()
        }));
        let now = self.instant(time);
        let (handle, connection) =
            self.endpoint
                .connect(now, client, server, crate::credentials::SERVER_NAME)?;
        self.add(handle, connection);
        Ok(())
    }

    fn add(&mut self, handle: ConnectionHandle, connection: quinn_proto::Connection) {
        self.connections.push(QuinnConnection {
            connection,
            events: Vec::new(),
            handle,
            outgoing: Vec::new(),
        });
    }

    /// The instant of simulated `time`, for calls on the endpoint and its connections, which also sets the wall clock to it.
    pub fn instant(&self, time: Duration) -> Instant {
        let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        self.system.0.store(nanos, Ordering::Relaxed);
        self.epoch + time
    }

    /// Passes the connections' events for the endpoint to it, and its answers back, keeps the connections' own events, and moves those that drained, whose handles the endpoint frees, to [`drained`](Self::drained).
    fn poll(&mut self) {
        let mut index = 0;
        while index < self.connections.len() {
            let connection = &mut self.connections[index];
            let mut drained = false;
            while let Some(event) = connection.connection.poll_endpoint_events() {
                drained |= event.is_drained();
                if let Some(event) = self.endpoint.handle_event(connection.handle, event) {
                    connection.connection.handle_event(event);
                }
            }
            while let Some(event) = connection.connection.poll() {
                connection.events.push(event);
            }
            if drained {
                self.drained.push(self.connections.remove(index));
            } else {
                index += 1;
            }
        }
    }

    /// Every connection, those that drained first.
    pub fn every_connection(&self) -> impl Iterator<Item = &QuinnConnection> {
        self.drained.iter().chain(&self.connections)
    }
}

impl Node for Quinn {
    fn receive(&mut self, from: SocketAddr, datagram: &mut [u8], time: Duration) {
        let now = self.instant(time);
        self.buffer.clear();
        let event = self.endpoint.handle(
            now,
            from,
            None,
            None,
            BytesMut::from(&datagram[..]),
            &mut self.buffer,
        );
        let transmit = match event {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                let connection = self
                    .connections
                    .iter_mut()
                    .find(|connection| connection.handle == handle)
                    .expect("the endpoint gives events only for connections that have not drained, which are those kept here");
                connection.connection.handle_event(event);
                None
            }
            Some(DatagramEvent::NewConnection(incoming)) if self.retry && incoming.may_retry() => {
                let retry = self.endpoint.retry(incoming, &mut self.buffer);
                Some(retry.expect("an Initial packet without a Retry token may be retried"))
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                match self.endpoint.accept(incoming, now, &mut self.buffer, None) {
                    Ok((handle, connection)) => {
                        self.add(handle, connection);
                        None
                    }
                    // As when the client's first Initial packet fails authentication, which quinn checks only on accepting it.
                    Err(error) => error.response,
                }
            }
            Some(DatagramEvent::Response(transmit)) => Some(transmit),
            None => None,
        };
        if let Some(transmit) = transmit {
            self.answers
                .push_back((transmit.destination, self.buffer[..transmit.size].to_vec()));
        }
    }

    fn send(&mut self, output: &mut [u8], time: Duration) -> Option<(SocketAddr, usize)> {
        if let Some((to, answer)) = self.answers.pop_front() {
            output[..answer.len()].copy_from_slice(&answer);
            return Some((to, answer.len()));
        }
        let now = self.instant(time);
        self.poll();
        for connection in &mut self.connections {
            connection.write();
        }
        let count = self.connections.len();
        for offset in 0..count {
            let index = (self.next + offset) % count;
            self.buffer.clear();
            // One datagram at a time, without segmentation offload, of at most 1200 bytes, since the endpoint runs no MTU discovery.
            if let Some(transmit) =
                self.connections[index]
                    .connection
                    .poll_transmit(now, 1, &mut self.buffer)
            {
                self.next = index + 1;
                output[..transmit.size].copy_from_slice(&self.buffer[..transmit.size]);
                return Some((transmit.destination, transmit.size));
            }
        }
        None
    }

    fn deadline(&mut self) -> Option<Duration> {
        let epoch = self.epoch;
        self.connections
            .iter_mut()
            .filter_map(|connection| connection.connection.poll_timeout())
            .min()
            .map(|deadline| deadline.saturating_duration_since(epoch))
    }

    fn on_deadline(&mut self, time: Duration) {
        let now = self.instant(time);
        for connection in &mut self.connections {
            if connection
                .connection
                .poll_timeout()
                .is_some_and(|deadline| deadline <= now)
            {
                connection.connection.handle_timeout(now);
            }
        }
    }
}

/// The wall-clock time at simulated time zero for quinn's endpoints, since the Unix epoch: the start of 2026.
pub const SYSTEM_START: Duration = ConnectionIdGenerator::EPOCH;

/// A quinn endpoint's wall clock: the simulated time in nanoseconds, after [`SYSTEM_START`].
#[derive(Debug)]
struct SimulatedSystemTime(AtomicU64);

impl TimeSource for SimulatedSystemTime {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + SYSTEM_START + Duration::from_nanos(self.0.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests;
