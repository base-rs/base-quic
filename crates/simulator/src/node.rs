// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The nodes a simulation runs: base-quic's client and server, and quinn's endpoint as either.

use crate::random::Random;
use crate::simulation::Node;
use base_endpoint::tls::{Acceptor, Connector};
use base_quic::connection::{Connection, DATAGRAM_SIZE, State};
use base_quic::endpoint::{AddressValidation, Endpoint, Handle, Received, Timestamp};
use base_quic::retry::RetryTokens;
use base_quic::tls::QuicConnection;
use base_quic::transport_parameters::TransportParameters;
use base_quic::wire::{
    Codepoint, ConnectionId, ConnectionIdCodec, ConnectionIdGenerator, IssueError, RandomSource,
    RoutingConfiguration, ServerId, Version,
};
use bytes::BytesMut;
use quinn_proto::{
    ConnectionHandle, DatagramEvent, EndpointConfig, Event, HashedConnectionIdGenerator, TimeSource,
};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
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
        })
    }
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
            self.connection.receive(datagram, time);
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
}

impl Node for Server {
    fn receive(&mut self, from: SocketAddr, datagram: &mut [u8], time: Duration) {
        let timestamp = self.timestamp(time);
        match self
            .endpoint
            .receive(datagram, from, timestamp, &mut self.output)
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
                });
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
}

impl QuinnConnection {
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
    /// Its connections, in the order they started.
    pub connections: Vec<QuinnConnection>,
    /// Whether, as a server, it answers an Initial packet that carries no Retry token with a Retry.
    pub retry: bool,
    epoch: Instant,
    system: Arc<SimulatedSystemTime>,
    answers: VecDeque<(SocketAddr, Vec<u8>)>,
    buffer: Vec<u8>,
}

impl Quinn {
    /// An endpoint, a server with `server` if it is `Some`, its random choices and its identifiers' key from `random`.
    pub fn new(server: Option<quinn_proto::ServerConfig>, random: &mut Random) -> Self {
        let mut seed = [0; 32];
        random.fill(&mut seed);
        let key = random.next_u64();
        let mut configuration = EndpointConfig::default();
        configuration.cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(key)));
        let system = Arc::new(SimulatedSystemTime(AtomicU64::new(0)));
        let server = server.map(|mut server| {
            server.time_source(Arc::clone(&system) as Arc<dyn TimeSource>);
            Arc::new(server)
        });
        let endpoint =
            quinn_proto::Endpoint::new(Arc::new(configuration), server, false, Some(seed));
        Self {
            endpoint,
            connections: Vec::new(),
            retry: false,
            epoch: Instant::now(),
            system,
            answers: VecDeque::new(),
            buffer: Vec::new(),
        }
    }

    /// Starts a connection at `time` to the server at `server` with `client`.
    ///
    /// # Errors
    ///
    /// quinn's, if it cannot start the connection.
    pub fn connect(
        &mut self,
        client: quinn_proto::ClientConfig,
        server: SocketAddr,
        time: Duration,
    ) -> Result<(), quinn_proto::ConnectError> {
        let (handle, connection) = self.endpoint.connect(
            self.epoch + time,
            client,
            server,
            crate::credentials::SERVER_NAME,
        )?;
        self.add(handle, connection);
        Ok(())
    }

    fn add(&mut self, handle: ConnectionHandle, connection: quinn_proto::Connection) {
        self.connections.push(QuinnConnection {
            connection,
            events: Vec::new(),
            handle,
        });
    }

    /// The instant of simulated `time`, for calls on the endpoint and its connections, which also sets the wall clock to it.
    pub fn instant(&self, time: Duration) -> Instant {
        let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        self.system.0.store(nanos, Ordering::Relaxed);
        self.epoch + time
    }

    /// Passes the connections' events for the endpoint to it, and its answers back, and keeps the connections' own events.
    fn poll(&mut self) {
        for connection in &mut self.connections {
            while let Some(event) = connection.connection.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(connection.handle, event) {
                    connection.connection.handle_event(event);
                }
            }
            while let Some(event) = connection.connection.poll() {
                connection.events.push(event);
            }
        }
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
                    .expect(
                        "the endpoint gives events only for connections it started, which stay",
                    );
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
            self.buffer.clear();
            // One datagram at a time, without segmentation offload, of at most quinn's initial MTU, 1200 bytes, since it runs no MTU discovery.
            if let Some(transmit) = connection
                .connection
                .poll_transmit(now, 1, &mut self.buffer)
            {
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
