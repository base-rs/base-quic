// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Handshakes and closes between a connection and quinn's, through its sans-I/O endpoint, in memory.

use super::*;
use crate::support::{certificate, providers_of};
use ::rustls::{
    RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    version::TLS13,
};
use bytes::BytesMut;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ApplicationClose, ClientConfig, ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig,
    Event, ServerConfig,
};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Instant;

/// Where each side's datagrams come from, as quinn sees them.
const ADDRESS: SocketAddr = SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::LOCALHOST), 4433);

fn provider() -> Arc<::rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// A quinn endpoint with at most one connection.
struct Quinn {
    endpoint: Endpoint,
    connection: Option<(ConnectionHandle, quinn_proto::Connection)>,
    epoch: Instant,
    /// Whether the server answers the first Initial with a Retry.
    retry: bool,
    events: Vec<Event>,
}

impl Quinn {
    fn new(server: Option<ServerConfig>, epoch: Instant) -> Self {
        let endpoint = Endpoint::new(
            Arc::new(EndpointConfig::default()),
            server.map(Arc::new),
            false,
            Some([7; 32]),
        );
        Self {
            endpoint,
            connection: None,
            epoch,
            retry: false,
            events: Vec::new(),
        }
    }

    fn now(&self, time: Duration) -> Instant {
        self.epoch + time
    }

    /// Takes a datagram, returning any the endpoint answers it with itself.
    fn receive(&mut self, datagram: &[u8], time: Duration) -> Vec<Vec<u8>> {
        let now = self.now(time);
        let mut buffer = Vec::new();
        let event = self.endpoint.handle(
            now,
            ADDRESS,
            None,
            None,
            BytesMut::from(datagram),
            &mut buffer,
        );
        match event {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                let (expected, connection) = self.connection.as_mut().unwrap();
                assert_eq!(handle, *expected);
                connection.handle_event(event);
                Vec::new()
            }
            Some(DatagramEvent::NewConnection(incoming)) if self.retry => {
                self.retry = false;
                let transmit = self.endpoint.retry(incoming, &mut buffer).unwrap();
                vec![buffer[..transmit.size].to_vec()]
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                let accepted = self.endpoint.accept(incoming, now, &mut buffer, None);
                self.connection = Some(accepted.unwrap());
                Vec::new()
            }
            Some(DatagramEvent::Response(transmit)) => vec![buffer[..transmit.size].to_vec()],
            None => Vec::new(),
        }
    }

    /// The datagrams the connection has to send now, after taking what its endpoint has for it.
    fn flush(&mut self, time: Duration) -> Vec<Vec<u8>> {
        let now = self.now(time);
        let Some((handle, connection)) = &mut self.connection else {
            return Vec::new();
        };
        while let Some(event) = connection.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(*handle, event) {
                connection.handle_event(event);
            }
        }
        while let Some(event) = connection.poll() {
            self.events.push(event);
        }
        let mut datagrams = Vec::new();
        let mut buffer = Vec::new();
        while let Some(transmit) = connection.poll_transmit(now, 1, &mut buffer) {
            datagrams.push(buffer[..transmit.size].to_vec());
            buffer.clear();
        }
        datagrams
    }

    fn deadline(&mut self) -> Option<Duration> {
        let (_, connection) = self.connection.as_mut()?;
        Some(connection.poll_timeout()? - self.epoch)
    }

    fn on_deadline(&mut self, time: Duration) {
        let now = self.now(time);
        if let Some((_, connection)) = &mut self.connection {
            connection.handle_timeout(now);
        }
    }

    fn connection(&mut self) -> &mut quinn_proto::Connection {
        &mut self.connection.as_mut().unwrap().1
    }
}

/// Lets `ours` and `quinn` exchange datagrams from `time` until neither has more to send, taking deadlines due within a second; returns the time it ended.
fn exchange_with(
    ours: &mut Peer,
    connector: &Faulty<Connector>,
    quinn: &mut Quinn,
    mut time: Duration,
) -> Duration {
    for _ in 0..60 {
        let from_ours = flush(ours, time);
        for datagram in &from_ours {
            for mut response in quinn.receive(datagram, time) {
                if !ours.receive_retry(connector, &response).unwrap() {
                    ours.receive(&mut response, time);
                }
            }
        }
        let from_quinn = quinn.flush(time);
        for mut datagram in from_quinn.iter().cloned() {
            ours.receive(&mut datagram, time);
        }
        if from_ours.is_empty() && from_quinn.is_empty() {
            let next = [ours.deadline(), quinn.deadline()]
                .into_iter()
                .flatten()
                .min()
                .filter(|&next| next < time + Duration::from_secs(1));
            let Some(next) = next else {
                return time;
            };
            time = time.max(next);
            ours.on_deadline(time);
            quinn.on_deadline(time);
        }
    }
    panic!("an exchange that never ends");
}

/// A quinn server with `certificate` and `key` in PEM, and a client of the default provider that trusts it.
fn quinn_server(certificate: &str, key: &str) -> ServerConfig {
    let der = CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap();
    let key = PrivatePkcs8KeyDer::from_pem_slice(key.as_bytes()).unwrap();
    let config = ::rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], PrivateKeyDer::from(key))
        .unwrap();
    ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(config).unwrap()))
}

fn quinn_client(certificate: &str) -> ClientConfig {
    let der = CertificateDer::from_pem_slice(certificate.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let config = ::rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()))
}

fn connected(quinn: &mut Quinn) {
    assert!(!quinn.connection().is_handshaking());
    assert!(
        quinn
            .events
            .iter()
            .any(|event| matches!(event, Event::Connected))
    );
    assert!(
        !quinn
            .events
            .iter()
            .any(|event| matches!(event, Event::ConnectionLost { .. })),
        "{:?}",
        quinn.events
    );
}

/// Our client completes a handshake with quinn's server, answering a Retry if `retry`, and closes.
fn client_with_quinn_server(retry: bool) {
    let (certificate, key) = certificate(vec!["localhost".to_owned()]);
    let (connector, _) = faulty(providers_of(&certificate, &key));
    let mut quinn = Quinn::new(Some(quinn_server(&certificate, &key)), Instant::now());
    quinn.retry = retry;
    let mut client = connect(&connector, &TransportParameters::default());
    let time = exchange_with(&mut client, &connector, &mut quinn, TIME);
    assert_eq!(client.state(), State::Established);
    assert!(client.is_handshake_confirmed());
    assert_eq!(client.retry_source.is_some(), retry);
    connected(&mut quinn);
    client.close(VarInt::from_u32(3), b"bye", time);
    exchange_with(&mut client, &connector, &mut quinn, time);
    let lost = quinn.events.iter().find_map(|event| match event {
        Event::ConnectionLost { reason } => Some(reason.clone()),
        _ => None,
    });
    let Some(quinn_proto::ConnectionError::ApplicationClosed(ApplicationClose {
        error_code,
        reason,
    })) = lost
    else {
        panic!("{lost:?}");
    };
    assert_eq!((error_code.into_inner(), &reason[..]), (3, &b"bye"[..]));
}

#[test]
fn a_client_completes_a_handshake_with_quinn() {
    client_with_quinn_server(false);
}

#[test]
fn a_client_completes_a_handshake_with_quinn_after_its_retry() {
    client_with_quinn_server(true);
}

#[test]
fn a_server_completes_a_handshake_with_quinn() {
    let (certificate, key) = certificate(vec!["localhost".to_owned()]);
    let (connector, acceptor) = faulty(providers_of(&certificate, &key));
    let mut quinn = Quinn::new(None, Instant::now());
    let (handle, connection) = quinn
        .endpoint
        .connect(
            quinn.now(TIME),
            quinn_client(&certificate),
            ADDRESS,
            "localhost",
        )
        .unwrap();
    quinn.connection = Some((handle, connection));
    let mut first = quinn.flush(TIME);
    let mut server = accept(&acceptor, &mut first, None);
    let time = exchange_with(&mut server, &connector, &mut quinn, TIME);
    assert_eq!(server.state(), State::Established);
    assert!(server.is_handshake_confirmed());
    connected(&mut quinn);
    let now = quinn.now(time);
    quinn
        .connection()
        .close(now, quinn_proto::VarInt::from_u32(5), b"done"[..].into());
    exchange_with(&mut server, &connector, &mut quinn, time);
    assert_eq!(server.state(), State::Draining);
    assert_eq!(
        server.error(),
        Some(&ConnectionError::Remote(Close {
            error_code: 5,
            frame_type: None,
            reason: b"done".to_vec(),
        }))
    );
}
