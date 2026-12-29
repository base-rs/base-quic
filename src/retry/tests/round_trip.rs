// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A Retry between the default provider's client and server. The client's first Initial packets, with real long headers, draw a Retry. The client verifies it and sends its ClientHello again, with the token, to the server's new identifier, under Initial keys for it. The server accepts the token, starts its handshake with the original destination identifier in its transport parameters, and the handshake completes, each side checking the identifiers the other sent.

use super::{
    CLIENT, LIFETIME, ORIGINAL, SOURCE, Sequence, TIME, address, long_header, long_packet,
};
use crate::crypto::{Crypto, OpenError};
use crate::frame::{Frame, Frames};
use crate::retry::{RetryTokens, verify};
use crate::support::{Endpoint, providers};
use crate::tls::{Level, QuicAccept, QuicConnect, QuicSession, Version as TlsVersion};
use crate::transport_parameters::{Role, TransportParameters};
use crate::wire::{
    ConnectionId, LongHeaderFields, LongPacket, LongPacketType, MINIMUM_INITIAL_DATAGRAM_SIZE,
    PacketNumber, Version,
};
use std::time::Duration;

/// The server's source identifier in its Initial packets.
const SERVER: [u8; 8] = [0x53; 8];

/// The most handshake data an Initial packet carries here, so that the ClientHello may take several.
const CHUNK_SIZE: usize = 1000;

fn encoded(parameters: &TransportParameters) -> Vec<u8> {
    let mut output = [0; 256];
    let size = parameters.encode(&mut output).unwrap();
    output[..size].to_vec()
}

/// The client's Initial packets carrying `hello`, each in a datagram of its own padded to the minimum size, to `destination` with `token`.
fn initial_datagrams(
    client: &mut Endpoint,
    destination: &[u8],
    token: &[u8],
    hello: &[u8],
) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    for (chunk, data) in hello.chunks(CHUNK_SIZE).enumerate() {
        let mut datagram = vec![0; MINIMUM_INITIAL_DATAGRAM_SIZE];
        let layout = LongHeaderFields {
            version: Version::V1,
            packet_type: LongPacketType::Initial,
            destination,
            source: &CLIENT,
            token,
            packet_number_size: 4,
            fixed_bit: true,
        }
        .encode(&mut datagram)
        .unwrap();
        let at = layout.packet_number_offset();
        let frame = Frame::Crypto {
            offset: (chunk * CHUNK_SIZE) as u64,
            data,
        };
        // The zeros after the frame are PADDING.
        frame.encode(&mut datagram[at + 4..]).unwrap();
        layout
            .set_length(&mut datagram, MINIMUM_INITIAL_DATAGRAM_SIZE - at)
            .unwrap();
        let number = PacketNumber::new(client.next[0]).unwrap();
        client.next[0] += 1;
        client
            .crypto
            .seal(Level::Initial, number, at, &mut datagram)
            .unwrap();
        datagrams.push(datagram);
    }
    datagrams
}

/// Opens an Initial packet of the client's at the server, passing on its CRYPTO data.
fn receive_initial(server: &mut Endpoint, mut datagram: Vec<u8>) -> Result<(), OpenError> {
    let packet = long_packet(&datagram);
    let (at, size) = (packet.packet_number_offset(), packet.packet().len());
    let opened =
        server
            .crypto
            .open(Level::Initial, server.largest[0], at, &mut datagram[..size])?;
    server.largest[0] = server.largest[0].max(Some(opened.header.packet_number()));
    for frame in Frames::new(opened.plaintext) {
        match frame.unwrap() {
            Frame::Crypto { offset, data } => server
                .crypto
                .receive_crypto(Level::Initial, offset, data)
                .unwrap(),
            Frame::Padding { .. } => {}
            frame => panic!("unexpected {frame:?}"),
        }
    }
    Ok(())
}

#[test]
fn a_client_and_server_complete_a_handshake_through_a_retry() {
    let (connector, acceptor) = providers();
    let mut random = Sequence(3);
    let mut tokens = RetryTokens::new(acceptor.clone(), &mut random, LIFETIME).unwrap();

    let parameters = encoded(&TransportParameters {
        initial_source_connection_id: ConnectionId::new(&CLIENT),
        ..TransportParameters::default()
    });
    let session = connector
        .connect("localhost", TlsVersion::V1, &parameters)
        .unwrap();
    let keys = connector.initial_keys(TlsVersion::V1, &ORIGINAL).unwrap();
    let mut client = Endpoint {
        crypto: Crypto::new(Role::Client, session, keys),
        next: [0; 3],
        largest: [None; 3],
    };
    let mut hello = Vec::new();
    let data = client.crypto.write_handshake(&mut hello).unwrap().unwrap();
    assert_eq!((data.level, data.offset), (Level::Initial, 0));
    assert!(client.crypto.write_handshake(&mut hello).unwrap().is_none());
    let first = initial_datagrams(&mut client, &ORIGINAL, b"", &hello);

    // The server answers the first datagram, which carries no token, with a Retry, and keeps nothing.
    let packet = long_packet(&first[0]);
    assert!(packet.token().is_empty());
    let mut output = [0; 256];
    let retry = tokens
        .retry(
            &mut random,
            packet.header(),
            &SOURCE,
            address(),
            TIME,
            &mut output,
        )
        .unwrap()
        .to_vec();

    // The client verifies it, and sends its ClientHello again to the new identifier, with the token, under Initial keys for that identifier, continuing its packet numbers.
    let retry = long_packet(&retry);
    assert!(verify(&connector, Version::V1, &ORIGINAL, &retry).unwrap());
    let destination = retry.header().source().to_vec();
    assert_eq!(destination, SOURCE);
    let token = retry.token().to_vec();
    let keys = connector
        .initial_keys(TlsVersion::V1, &destination)
        .unwrap();
    client.crypto.replace_initial_keys(keys);
    let second = initial_datagrams(&mut client, &destination, &token, &hello);
    assert_eq!(client.next[0] as usize, 2 * first.len());

    // The server accepts the token, which gives back the original identifier, and starts its handshake with Initial keys for the identifier the client now uses.
    let header = long_header(&second[0]);
    let original = tokens
        .validate(
            LongPacket::parse(header).unwrap().token(),
            &header,
            address(),
            TIME + Duration::from_millis(50),
        )
        .unwrap();
    assert_eq!(original.as_bytes(), ORIGINAL);
    let parameters = encoded(&TransportParameters {
        original_destination_connection_id: Some(original),
        retry_source_connection_id: ConnectionId::new(header.destination()),
        initial_source_connection_id: ConnectionId::new(&SERVER),
        ..TransportParameters::default()
    });
    let session = acceptor.accept(TlsVersion::V1, &parameters).unwrap();
    let keys = acceptor
        .initial_keys(TlsVersion::V1, header.destination())
        .unwrap();
    let mut server = Endpoint {
        crypto: Crypto::new(Role::Server, session, keys),
        next: [0; 3],
        largest: [None; 3],
    };
    // Packets under the original identifier's keys do not open.
    assert_eq!(
        receive_initial(&mut server, first[0].clone()),
        Err(OpenError::Unauthentic)
    );
    for datagram in second {
        receive_initial(&mut server, datagram).unwrap();
    }

    let flight = server.flush();
    let finished = client.receive(flight);
    let tickets = server.receive(finished);
    assert!(client.receive(tickets).is_empty());
    client.crypto.confirm_handshake();
    assert!(!client.crypto.session().is_handshaking());
    assert!(server.crypto.is_confirmed());
    // The client discarded its Initial keys, the replaced ones.
    let late = client.open(Level::Initial, vec![0xc3; 40]);
    assert_eq!(late, Err(OpenError::NoKeys));

    // Each side checks the identifiers the other sent against those its packets used.
    let from_server = TransportParameters::parse(
        client.crypto.session().peer_transport_parameters().unwrap(),
        Role::Server,
    )
    .unwrap();
    assert_eq!(
        from_server.check_server_connection_ids(&SERVER, &ORIGINAL, Some(&destination)),
        Ok(())
    );
    assert!(
        from_server
            .check_server_connection_ids(&SERVER, &ORIGINAL, None)
            .is_err()
    );
    let from_client = TransportParameters::parse(
        server.crypto.session().peer_transport_parameters().unwrap(),
        Role::Client,
    )
    .unwrap();
    assert_eq!(from_client.check_client_connection_ids(&CLIENT), Ok(()));
}
