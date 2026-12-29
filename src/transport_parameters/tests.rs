// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    PreferredAddress, Role, TransportParameterError, TransportParameterErrorKind,
    TransportParameters,
};
use crate::TransportErrorCode;
use base_quic_wire::ConnectionId;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::{format, vec::Vec};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn error(
    id: u64,
    kind: TransportParameterErrorKind,
) -> Result<TransportParameters, TransportParameterError> {
    Err(TransportParameterError { id, kind })
}

/// RFC 9001 Appendix A.2: the client's `quic_transport_parameters` extension, from its ClientHello.
#[test]
fn reads_the_client_parameters_of_rfc_9001() {
    let input = hex(concat!(
        "0408ffffffffffffffff",
        "05048000ffff",
        "07048000ffff",
        "080110",
        "010480007530",
        "090110",
        "0f088394c8f03e515708",
        "06048000ffff",
    ));
    let parameters = TransportParameters::parse(&input, Role::Client).unwrap();
    assert_eq!(
        parameters,
        TransportParameters {
            max_idle_timeout: 30_000,
            initial_max_data: (1 << 62) - 1,
            initial_max_stream_data_bidi_local: 65535,
            initial_max_stream_data_bidi_remote: 65535,
            initial_max_stream_data_uni: 65535,
            initial_max_streams_bidi: 16,
            initial_max_streams_uni: 16,
            initial_source_connection_id: ConnectionId::new(&hex("8394c8f03e515708")),
            ..TransportParameters::default()
        }
    );
    // Written again, in another order and with the shortest integers, they read back alike.
    let mut output = [0u8; 128];
    let size = parameters.encode(&mut output).unwrap();
    assert_eq!(
        TransportParameters::parse(&output[..size], Role::Client),
        Ok(parameters)
    );
}

fn every_parameter() -> TransportParameters {
    TransportParameters {
        original_destination_connection_id: ConnectionId::new(&[1; 8]),
        max_idle_timeout: 10_000,
        stateless_reset_token: Some([2; 16]),
        max_udp_payload_size: 1472,
        initial_max_data: 1 << 20,
        initial_max_stream_data_bidi_local: 1 << 16,
        initial_max_stream_data_bidi_remote: 1 << 17,
        initial_max_stream_data_uni: 1 << 18,
        initial_max_streams_bidi: 1 << 60,
        initial_max_streams_uni: 3,
        ack_delay_exponent: 20,
        max_ack_delay: (1 << 14) - 1,
        disable_active_migration: true,
        preferred_address: Some(PreferredAddress {
            ipv4: Some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443)),
            ipv6: None,
            connection_id: ConnectionId::new(&[3; 20]).unwrap(),
            stateless_reset_token: [4; 16],
        }),
        active_connection_id_limit: 8,
        initial_source_connection_id: ConnectionId::new(&[]),
        retry_source_connection_id: ConnectionId::new(&[5; 4]),
        max_datagram_frame_size: Some(1200),
        grease_quic_bit: true,
    }
}

#[test]
fn every_parameter_round_trips() {
    let parameters = every_parameter();
    let mut output = [0u8; 256];
    let size = parameters.encode(&mut output).unwrap();
    assert_eq!(
        TransportParameters::parse(&output[..size], Role::Server),
        Ok(parameters)
    );
    for short in 0..size {
        assert_eq!(parameters.encode(&mut output[..short]), None, "{short}");
    }
    // The defaults are written as nothing at all.
    assert_eq!(TransportParameters::default().encode(&mut []), Some(0));
    assert_eq!(
        TransportParameters::parse(&[], Role::Client),
        Ok(TransportParameters::default())
    );
    // An IPv6 preferred address alone.
    let ipv6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4433, 0, 0);
    let parameters = TransportParameters {
        preferred_address: Some(PreferredAddress {
            ipv4: None,
            ipv6: Some(ipv6),
            connection_id: ConnectionId::new(&[6]).unwrap(),
            stateless_reset_token: [7; 16],
        }),
        ..TransportParameters::default()
    };
    let size = parameters.encode(&mut output).unwrap();
    assert_eq!(
        TransportParameters::parse(&output[..size], Role::Server),
        Ok(parameters)
    );
    // An address of zeros but a port is still an address.
    let mut value = hex("0d2a");
    value.extend_from_slice(&[0, 0, 0, 0, 0x01, 0xbb]);
    value.extend_from_slice(&[0; 18]);
    value.extend_from_slice(&[1, 9]);
    value.extend_from_slice(&[0; 16]);
    let address = TransportParameters::parse(&value, Role::Server)
        .unwrap()
        .preferred_address
        .unwrap();
    assert_eq!(
        address.ipv4,
        Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 443))
    );
    assert_eq!(address.ipv6, None);
    // An IPv4 address of zeros with a port, or a port of 0 with an address, is written and reads back.
    for ipv4 in [
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 443),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 0),
    ] {
        let parameters = preferred(Some(ipv4), None);
        let size = parameters.encode(&mut output).unwrap();
        assert_eq!(
            TransportParameters::parse(&output[..size], Role::Server),
            Ok(parameters)
        );
    }
    // A `max_datagram_frame_size` of 0 receives no DATAGRAM frames, as leaving it out does.
    assert_eq!(
        TransportParameters::parse(&hex("200100"), Role::Client),
        Ok(TransportParameters::default())
    );
    // The smallest `max_udp_payload_size`, and one beyond any UDP datagram.
    for (input, size) in [("030244b0", 1200), ("0304 80010000", 65536)] {
        let input = hex(&input.replace(' ', ""));
        assert_eq!(
            TransportParameters::parse(&input, Role::Client)
                .unwrap()
                .max_udp_payload_size,
            size
        );
    }
}

/// Parameters with only a preferred address.
fn preferred(ipv4: Option<SocketAddrV4>, ipv6: Option<SocketAddrV6>) -> TransportParameters {
    TransportParameters {
        preferred_address: Some(PreferredAddress {
            ipv4,
            ipv6,
            connection_id: ConnectionId::new(&[6]).unwrap(),
            stateless_reset_token: [7; 16],
        }),
        ..TransportParameters::default()
    }
}

#[test]
fn writing_refuses_what_reading_would() {
    let mut output = [0u8; 256];
    for parameters in [
        TransportParameters {
            max_udp_payload_size: 1199,
            ..TransportParameters::default()
        },
        TransportParameters {
            initial_max_streams_bidi: (1 << 60) + 1,
            ..TransportParameters::default()
        },
        TransportParameters {
            initial_max_streams_uni: (1 << 60) + 1,
            ..TransportParameters::default()
        },
        TransportParameters {
            ack_delay_exponent: 21,
            ..TransportParameters::default()
        },
        TransportParameters {
            max_ack_delay: 1 << 14,
            ..TransportParameters::default()
        },
        TransportParameters {
            active_connection_id_limit: 1,
            ..TransportParameters::default()
        },
        TransportParameters {
            initial_max_data: 1 << 62,
            ..TransportParameters::default()
        },
        TransportParameters {
            max_datagram_frame_size: Some(1 << 62),
            ..TransportParameters::default()
        },
        TransportParameters {
            max_datagram_frame_size: Some(0),
            ..TransportParameters::default()
        },
        TransportParameters {
            preferred_address: Some(PreferredAddress {
                ipv4: None,
                ipv6: None,
                connection_id: ConnectionId::EMPTY,
                stateless_reset_token: [0; 16],
            }),
            ..TransportParameters::default()
        },
        // Addresses that would read back as none, or without their flow label or scope.
        preferred(Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)), None),
        preferred(
            None,
            Some(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        ),
        preferred(
            None,
            Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 1, 0)),
        ),
        preferred(
            None,
            Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 1)),
        ),
    ] {
        assert_eq!(parameters.encode(&mut output), None, "{parameters:?}");
    }
}

#[test]
fn refuses_malformed_and_out_of_range_parameters() {
    use TransportParameterErrorKind::{Duplicate, Invalid, Malformed, ServerOnly};
    let parse = |text: &str, role| TransportParameters::parse(&hex(text), role);
    for (input, id, kind) in [
        // Truncated identifiers, sizes and values.
        ("40", 0, Malformed),
        ("01", 1, Malformed),
        ("0102", 1, Malformed),
        // Integers that do not fill their value, or are cut short.
        ("01020500", 1, Malformed),
        ("010140", 1, Malformed),
        ("0100", 1, Malformed),
        // Values out of range.
        ("030244af", 3, Invalid),
        ("0808d000000000000001", 8, Invalid),
        ("0908d000000000000001", 9, Invalid),
        ("0a0115", 0x0a, Invalid),
        ("0a088000000000000015", 0x0a, Malformed),
        ("0a08c000000100000000", 0x0a, Invalid),
        ("0b028000", 0x0b, Malformed),
        ("0b0480004000", 0x0b, Invalid),
        ("0e0101", 0x0e, Invalid),
        // Flags with a value.
        ("0c0100", 0x0c, Malformed),
        ("6ab20100", 0x2ab2, Malformed),
        // Identifiers too long, and tokens of the wrong size.
        (
            "0f15000000000000000000000000000000000000000000",
            0x0f,
            Invalid,
        ),
        ("020f000000000000000000000000000000", 2, Malformed),
        // Repeated.
        ("010100010100", 1, Duplicate),
        ("2001002001 00", 0x20, Duplicate),
        ("6ab2006ab200", 0x2ab2, Duplicate),
    ] {
        let input: std::string::String = input.split_whitespace().collect();
        assert_eq!(parse(&input, Role::Server), error(id, kind), "{input}");
    }
    // Every integer parameter with an empty value, and every identifier parameter with one too long.
    for id in [
        0x01u8, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0e, 0x20,
    ] {
        assert_eq!(
            TransportParameters::parse(&[id, 0], Role::Server),
            error(id.into(), Malformed)
        );
    }
    for id in [0x00u8, 0x0f, 0x10] {
        let mut input = std::vec![id, 21];
        input.resize(23, 0);
        assert_eq!(
            TransportParameters::parse(&input, Role::Server),
            error(id.into(), Invalid)
        );
    }
    // Server-only parameters from a client.
    for (input, id) in [
        ("0000", 0),
        ("021000000000000000000000000000000000", 2),
        ("1000", 0x10),
    ] {
        assert_eq!(parse(input, Role::Client), error(id, ServerOnly), "{input}");
        assert!(parse(input, Role::Server).is_ok(), "{input}");
    }
    assert_eq!(parse("0d00", Role::Client), error(0x0d, ServerOnly));
    // Preferred addresses of the wrong size, or with an empty or too long identifier.
    let address = |size: u8, extra: usize| {
        let mut value = std::vec![0u8; 24];
        value.push(size);
        value.resize(value.len() + usize::from(size) + 16 + extra, 0);
        let mut input = std::vec![0x0d, value.len() as u8];
        input.extend_from_slice(&value);
        TransportParameters::parse(&input, Role::Server)
    };
    assert_eq!(address(0, 0), error(0x0d, Invalid));
    assert_eq!(address(21, 0), error(0x0d, Invalid));
    assert_eq!(address(4, 1), error(0x0d, Malformed));
    assert!(address(4, 0).is_ok());
    assert_eq!(
        parse(
            "0d18000000000000000000000000000000000000000000000000",
            Role::Server
        ),
        error(0x0d, Malformed)
    );
    // Unknown and reserved parameters are ignored, however often they appear.
    let reserved = "1b01001b0100410000110400000001";
    assert_eq!(
        parse(reserved, Role::Client),
        Ok(TransportParameters::default())
    );
}

#[test]
fn errors_close_with_transport_parameter_error() {
    use TransportParameterErrorKind::{Duplicate, Invalid, Malformed, ServerOnly};
    for (kind, text) in [
        (Malformed, "transport parameter 0x3 malformed"),
        (Invalid, "transport parameter 0x3 out of range"),
        (Duplicate, "transport parameter 0x3 repeated"),
        (
            ServerOnly,
            "transport parameter 0x3 sent by a client, but a server's only",
        ),
    ] {
        let error = TransportParameterError { id: 3, kind };
        assert_eq!(format!("{error}"), text);
        assert_eq!(error.code(), TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    }
}

#[test]
fn a_server_checks_the_client_initial_source() {
    let mut parameters = TransportParameters::default();
    let error = Err(TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    assert_eq!(
        parameters.check_client_connection_ids(&[1; 8]),
        error,
        "absent"
    );
    parameters.initial_source_connection_id = ConnectionId::new(&[1; 8]);
    assert_eq!(parameters.check_client_connection_ids(&[1; 8]), Ok(()));
    assert_eq!(parameters.check_client_connection_ids(&[1; 7]), error);
    // A zero-length identifier is sent as a zero-length value.
    parameters.initial_source_connection_id = Some(ConnectionId::EMPTY);
    assert_eq!(parameters.check_client_connection_ids(b""), Ok(()));
}

#[test]
fn a_client_checks_the_server_identifiers_with_and_without_a_retry() {
    let (initial, original, retry) = ([1; 8], [2; 8], [3; 8]);
    let error = Err(TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
    let mut parameters = TransportParameters {
        initial_source_connection_id: ConnectionId::new(&initial),
        original_destination_connection_id: ConnectionId::new(&original),
        ..TransportParameters::default()
    };
    assert_eq!(
        parameters.check_server_connection_ids(&initial, &original, None),
        Ok(())
    );
    assert_eq!(
        parameters.check_server_connection_ids(&initial, &original, Some(&retry)),
        error,
        "absent after a Retry"
    );
    parameters.retry_source_connection_id = ConnectionId::new(&retry);
    assert_eq!(
        parameters.check_server_connection_ids(&initial, &original, Some(&retry)),
        Ok(())
    );
    assert_eq!(
        parameters.check_server_connection_ids(&initial, &original, None),
        error,
        "present without a Retry"
    );
    assert_eq!(
        parameters.check_server_connection_ids(&initial, &original, Some(&original)),
        error
    );
    assert_eq!(
        parameters.check_server_connection_ids(&retry, &original, Some(&retry)),
        error
    );
    assert_eq!(
        parameters.check_server_connection_ids(&initial, &retry, Some(&retry)),
        error
    );
    for absent in [
        TransportParameters {
            initial_source_connection_id: None,
            ..parameters
        },
        TransportParameters {
            original_destination_connection_id: None,
            ..parameters
        },
    ] {
        assert_eq!(
            absent.check_server_connection_ids(&initial, &original, Some(&retry)),
            error
        );
    }
}
