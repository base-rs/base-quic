// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A toy provider for the fuzz target of `base_quic::retry`.

use crate::session::{Key, Mask, Session};
use base_quic::protection::TAG_SIZE;
use base_quic::tls::{DirectionalKeys, Keys, QuicAccept, QuicConnect, Version};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;

/// A provider of toy keys: Initial keys named by a hash of the connection identifier, so that each identifier has its own, and Retry tags that are a SipHash of the pseudo-packet under the version.
pub struct Provider;

impl Provider {
    fn initial(connection_id: &[u8], local: bool) -> Keys<Key, Mask> {
        let mut hasher = DefaultHasher::new();
        connection_id.hash(&mut hasher);
        let id = hasher.finish();
        let (local_id, remote_id) = if local { (id, !id) } else { (!id, id) };
        Keys {
            local: DirectionalKeys {
                packet: Key(local_id),
                header: Mask(local_id as u8),
            },
            remote: DirectionalKeys {
                packet: Key(remote_id),
                header: Mask(remote_id as u8),
            },
        }
    }

    fn tag(version: Version, pseudo_packet: &[u8]) -> [u8; TAG_SIZE] {
        Key(if version == Version::V1 { 1 } else { 2 }).tag(0, b"retry", pseudo_packet)
    }
}

impl QuicAccept for Provider {
    type Session = Session;

    fn initial_keys(&self, _version: Version, connection_id: &[u8]) -> io::Result<Keys<Key, Mask>> {
        Ok(Self::initial(connection_id, false))
    }

    fn accept(&self, _version: Version, _transport_parameters: &[u8]) -> io::Result<Session> {
        Ok(Session::default())
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        Ok(Self::tag(version, pseudo_packet))
    }
}

impl QuicConnect for Provider {
    type Session = Session;

    fn initial_keys(&self, _version: Version, connection_id: &[u8]) -> io::Result<Keys<Key, Mask>> {
        Ok(Self::initial(connection_id, true))
    }

    fn connect(
        &self,
        _server_name: &str,
        _version: Version,
        _transport_parameters: &[u8],
    ) -> io::Result<Session> {
        Ok(Session::default())
    }

    fn retry_integrity_tag(
        &self,
        version: Version,
        pseudo_packet: &[u8],
    ) -> io::Result<[u8; TAG_SIZE]> {
        Ok(Self::tag(version, pseudo_packet))
    }
}
