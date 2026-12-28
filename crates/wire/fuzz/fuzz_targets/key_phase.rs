// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Two endpoints exchange 1-RTT packets, which the fuzzer reorders, drops and corrupts, while either updates its keys, acknowledges or discards its previous keys. An honest packet never closes the connection, and every packet that opens is the one that was sealed.

#![no_main]

use base_quic::crypto::{Crypto, OpenError};
use base_quic::tls::{KeyChange, Level};
use base_quic::transport_parameters::Role;
use base_quic::wire::PacketNumber;
use libfuzzer_sys::fuzz_target;

#[path = "common/session.rs"]
mod session;
use session::{Session, keys};

struct Endpoint {
    crypto: Crypto<Session>,
    next: u64,
    largest: Option<PacketNumber>,
    /// The packets sealed for the peer and not yet delivered, with their payloads.
    in_flight: Vec<(Vec<u8>, Vec<u8>)>,
}

fn endpoint(role: Role, even: bool) -> Endpoint {
    let (local, remote) = if even { (10, 11) } else { (11, 10) };
    let session = Session {
        writes: vec![
            KeyChange::Handshake(keys(20, 21)),
            KeyChange::OneRtt(keys(local, remote)),
        ],
        even,
        ..Session::default()
    };
    let mut crypto = Crypto::new(role, session, keys(1, 2));
    let mut output = Vec::new();
    while crypto.write_handshake(&mut output).is_some() {}
    crypto.confirm_handshake();
    Endpoint {
        crypto,
        next: 0,
        largest: None,
        in_flight: Vec::new(),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut endpoints = [endpoint(Role::Client, true), endpoint(Role::Server, false)];
    let mut bytes = data.iter().copied();
    while let Some(operation) = bytes.next() {
        let this = usize::from(operation & 1);
        let argument = bytes.next().unwrap_or(0);
        match operation >> 1 & 7 {
            0 | 1 => {
                let endpoint = &mut endpoints[this];
                let payload = endpoint.next.to_le_bytes().to_vec();
                let mut packet = vec![0x43 | (argument & 0x04), 0, 0, 0, 0];
                packet.extend_from_slice(&payload);
                packet.resize(packet.len() + 16 + usize::from(argument >> 4), 0);
                endpoint
                    .crypto
                    .seal(
                        Level::OneRtt,
                        PacketNumber::new(endpoint.next).unwrap(),
                        1,
                        &mut packet,
                    )
                    .unwrap();
                endpoint.next += 1;
                endpoint.in_flight.push((packet, payload));
            }
            2 | 3 => {
                let [first, second] = &mut endpoints;
                let (sender, receiver) = if this == 0 {
                    (first, second)
                } else {
                    (second, first)
                };
                if sender.in_flight.is_empty() {
                    continue;
                }
                let index = usize::from(argument) % sender.in_flight.len();
                let (mut packet, payload) = sender.in_flight.remove(index);
                let corrupt = operation & 0x80 != 0;
                if corrupt {
                    let at = usize::from(argument) % packet.len();
                    packet[at] ^= 1 << (argument % 8);
                }
                match receiver
                    .crypto
                    .open(Level::OneRtt, receiver.largest, 1, &mut packet)
                {
                    Ok(opened) => {
                        if !corrupt {
                            assert_eq!(&opened.plaintext[..8], &payload[..]);
                        }
                        receiver.largest =
                            receiver.largest.max(Some(opened.header.packet_number()));
                    }
                    Err(OpenError::Close(code)) => assert!(
                        corrupt,
                        "an honest packet closed the connection with {code}"
                    ),
                    Err(_) => {}
                }
            }
            4 => {
                endpoints[this].crypto.update_keys();
            }
            5 => {
                // The peer acknowledges the largest packet it received from this endpoint.
                if let Some(largest) = endpoints[1 - this].largest {
                    endpoints[this].crypto.on_acknowledged(largest);
                }
            }
            6 => endpoints[this].crypto.discard_previous_keys(),
            _ => {
                // The packets in flight from this endpoint are lost.
                endpoints[this].in_flight.clear();
            }
        }
    }
});
