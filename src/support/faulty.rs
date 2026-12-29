// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A provider that fails where a test asks, and otherwise does as the provider it wraps does, with sessions and keys that do the same.

use crate::tls::{
    CryptoError, DirectionalKeys, KeyChange, Keys, Level, PacketKey, PacketKeys, QuicAccept,
    QuicConnect, QuicSession, SessionKeys, TAG_SIZE, Version,
};
use base_endpoint::tls::TlsSession;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

/// Where a provider, and the sessions and keys it makes, fail.
#[derive(Default)]
pub(crate) struct Faults {
    /// `connect` and `accept` fail.
    pub start: bool,
    /// `initial_keys` fails.
    pub initial_keys: bool,
    pub retry_tag: bool,
    pub seal: bool,
    /// Every key's integrity limit, instead of the provider's.
    pub integrity_limit: Option<u64>,
    /// The transport parameters a session sends, instead of those the connection encodes.
    pub parameters: Option<Vec<u8>>,
}

/// A provider, session or packet key around `inner`.
pub(crate) struct Faulty<T> {
    pub inner: T,
    faults: Arc<Mutex<Faults>>,
}

impl<T> Faulty<T> {
    /// `inner`, failing nowhere until a test says where.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            faults: Arc::default(),
        }
    }

    /// Where this, and what it makes, fail.
    pub fn faults(&self) -> MutexGuard<'_, Faults> {
        self.faults.lock().unwrap()
    }

    fn wrap<U>(&self, inner: U) -> Faulty<U> {
        Faulty {
            inner,
            faults: self.faults.clone(),
        }
    }

    fn keys<P, H>(&self, keys: Keys<P, H>) -> Keys<Faulty<P>, H> {
        let direction = |keys: DirectionalKeys<P, H>| DirectionalKeys {
            packet: self.wrap(keys.packet),
            header: keys.header,
        };
        Keys {
            local: direction(keys.local),
            remote: direction(keys.remote),
        }
    }

    fn initial_keys_from<P, H>(
        &self,
        keys: io::Result<Keys<P, H>>,
    ) -> io::Result<Keys<Faulty<P>, H>> {
        if self.faults().initial_keys {
            return Err(io::Error::other("no initial keys"));
        }
        keys.map(|keys| self.keys(keys))
    }

    fn start<S>(
        &self,
        start: impl FnOnce(&[u8]) -> io::Result<S>,
        parameters: &[u8],
    ) -> io::Result<Faulty<S>> {
        let faults = self.faults();
        if faults.start {
            return Err(io::Error::other("no session"));
        }
        let parameters = faults
            .parameters
            .clone()
            .unwrap_or_else(|| parameters.to_vec());
        drop(faults);
        start(&parameters).map(|session| self.wrap(session))
    }
}

impl<C: QuicConnect> QuicConnect for Faulty<C> {
    type Session = Faulty<C::Session>;

    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<Self::Session>> {
        self.initial_keys_from(self.inner.initial_keys(version, connection_id))
    }

    fn connect(
        &self,
        server_name: &str,
        version: Version,
        transport_parameters: &[u8],
    ) -> io::Result<Self::Session> {
        self.start(
            |parameters| self.inner.connect(server_name, version, parameters),
            transport_parameters,
        )
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        if self.faults().retry_tag {
            return Err(io::Error::other("no retry tag"));
        }
        self.inner.retry_integrity_tag(version, pseudo_packet)
    }
}

impl<A: QuicAccept> QuicAccept for Faulty<A> {
    type Session = Faulty<A::Session>;

    fn initial_keys(
        &self,
        version: Version,
        connection_id: &[u8],
    ) -> io::Result<SessionKeys<Self::Session>> {
        self.initial_keys_from(self.inner.initial_keys(version, connection_id))
    }

    fn accept(&self, version: Version, transport_parameters: &[u8]) -> io::Result<Self::Session> {
        self.start(
            |parameters| self.inner.accept(version, parameters),
            transport_parameters,
        )
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        if self.faults().retry_tag {
            return Err(io::Error::other("no retry tag"));
        }
        self.inner.retry_integrity_tag(version, pseudo_packet)
    }
}

impl<S: TlsSession> TlsSession for Faulty<S> {
    fn negotiated_protocol(&self) -> Option<&[u8]> {
        self.inner.negotiated_protocol()
    }

    fn peer_certificates(&self) -> impl ExactSizeIterator<Item = &[u8]> + Send {
        self.inner.peer_certificates()
    }
}

impl<S: QuicSession> QuicSession for Faulty<S> {
    type PacketKey = Faulty<S::PacketKey>;
    type HeaderKey = S::HeaderKey;

    fn read_handshake(&mut self, level: Level, data: &[u8]) -> io::Result<()> {
        self.inner.read_handshake(level, data)
    }

    fn write_handshake(
        &mut self,
        output: &mut Vec<u8>,
    ) -> Option<KeyChange<Self::PacketKey, Self::HeaderKey>> {
        Some(match self.inner.write_handshake(output)? {
            KeyChange::Handshake(keys) => KeyChange::Handshake(self.keys(keys)),
            KeyChange::OneRtt(keys) => KeyChange::OneRtt(self.keys(keys)),
        })
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn alert(&self) -> Option<u8> {
        self.inner.alert()
    }

    fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.inner.peer_transport_parameters()
    }

    fn next_packet_keys(&mut self) -> Option<PacketKeys<Self::PacketKey>> {
        self.inner.next_packet_keys().map(|keys| PacketKeys {
            local: self.wrap(keys.local),
            remote: self.wrap(keys.remote),
        })
    }
}

impl<P: PacketKey> PacketKey for Faulty<P> {
    fn seal_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<(), CryptoError> {
        if self.faults().seal {
            return Err(CryptoError);
        }
        self.inner.seal_in_place(packet_number, header, payload)
    }

    fn open_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        self.inner.open_in_place(packet_number, header, payload)
    }

    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        let limit = self.faults().integrity_limit;
        limit.unwrap_or_else(|| self.inner.integrity_limit())
    }
}
