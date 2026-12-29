// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A handshake between the default provider's client and server, through [`Crypto`] alone: CRYPTO data, out of order, in packets sealed and opened at each level, then key updates in both directions.

use super::super::Crypto;
use crate::support::{Endpoint, providers};
use crate::tls::{Level, QuicAccept, QuicConnect, QuicSession, Version};
use crate::transport_parameters::Role;
use crate::wire::PacketNumber;

const CONNECTION_ID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

/// A connected client and server, the client's handshake confirmed as `HANDSHAKE_DONE` would.
fn connect() -> (Endpoint, Endpoint) {
    let (connector, acceptor) = providers();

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
