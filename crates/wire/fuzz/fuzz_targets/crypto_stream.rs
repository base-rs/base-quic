// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Receives arbitrary CRYPTO frames, at any level, offset and size, of one stream per level, which must reach the session exactly once each and in order, and be refused only when they end past the reassembly window.

#![no_main]

use base_quic::TransportErrorCode;
use base_quic::crypto::{CRYPTO_BUFFER_SIZE_LIMIT, Crypto};
use base_quic::tls::Level;
use base_quic::transport_parameters::Role;
use libfuzzer_sys::fuzz_target;

#[path = "common/session.rs"]
mod session;
use session::{Session, keys};

const STREAM_SIZE: usize = 3 * CRYPTO_BUFFER_SIZE_LIMIT;

fuzz_target!(|data: &[u8]| {
    let stream: Vec<u8> = (0..STREAM_SIZE)
        .map(|offset| (offset ^ offset >> 8) as u8)
        .collect();
    let mut crypto = Crypto::new(Role::Client, Session::default(), keys(1, 2));
    let levels = [Level::Initial, Level::Handshake, Level::OneRtt];
    // Each record of five bytes is a frame: its level, its offset in 3-byte units (reaching past the window), and its size.
    for record in data.as_chunks::<5>().0 {
        let level = usize::from(record[0] % 3);
        let offset = (usize::from(u16::from_le_bytes([record[1], record[2]])) * 3).min(STREAM_SIZE);
        let size = (usize::from(u16::from_le_bytes([record[3], record[4]])) % 1500)
            .min(STREAM_SIZE - offset);
        let delivered = crypto.session().read[level].len();
        let result =
            crypto.receive_crypto(levels[level], offset as u64, &stream[offset..offset + size]);
        if size > 0 && offset + size > delivered + CRYPTO_BUFFER_SIZE_LIMIT {
            assert_eq!(result, Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED));
            assert_eq!(crypto.session().read[level].len(), delivered);
        } else {
            assert_eq!(result, Ok(()));
        }
    }
    for read in &crypto.session().read {
        assert_eq!(read[..], stream[..read.len()]);
    }
});
