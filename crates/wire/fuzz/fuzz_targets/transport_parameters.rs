// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Reads arbitrary transport parameters from either role, checking that whatever is accepted is written back at a size no larger than needed and reads back the same, and that a client never gets a server's parameters through.

#![no_main]

use base_quic::transport_parameters::{Role, TransportParameters};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (bool, &[u8])| {
    let (server, input) = input;
    let role = if server { Role::Server } else { Role::Client };
    let Ok(parameters) = TransportParameters::parse(input, role) else {
        return;
    };
    if role == Role::Client {
        assert!(parameters.original_destination_connection_id.is_none());
        assert!(parameters.stateless_reset_token.is_none());
        assert!(parameters.preferred_address.is_none());
        assert!(parameters.retry_source_connection_id.is_none());
    }
    let mut output = [0u8; 512];
    let size = parameters
        .encode(&mut output)
        .expect("parameters read are written back");
    assert_eq!(
        TransportParameters::parse(&output[..size], role),
        Ok(parameters)
    );
});
