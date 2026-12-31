// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::credentials::Credentials;

#[test]
fn a_servers_wall_clock_starts_at_its_generators_first_tick() {
    let mut random = Random::new(1);
    let credentials = Credentials::new(&mut random);
    let server = Server::new(
        credentials.acceptor(),
        TransportParameters::default(),
        AddressValidation::Never,
        random,
    )
    .unwrap();
    let start = server.timestamp(Duration::ZERO);
    assert_eq!(start.monotonic, Duration::ZERO);
    assert!(start.system > ConnectionIdGenerator::EPOCH);
    let later = server.timestamp(Duration::from_secs(3));
    assert_eq!(later.monotonic, Duration::from_secs(3));
    assert_eq!(later.system, start.system + Duration::from_secs(3));
}

#[test]
fn a_quinn_endpoints_wall_clock_follows_the_simulated_time() {
    let quinn = Quinn::new(None, &mut Random::new(1));
    let start = SystemTime::UNIX_EPOCH + SYSTEM_START;
    assert_eq!(quinn.system.now(), start);
    let instant = quinn.instant(Duration::from_secs(3));
    assert_eq!(instant - quinn.epoch, Duration::from_secs(3));
    assert_eq!(quinn.system.now(), start + Duration::from_secs(3));
}

#[test]
fn a_datagram_is_received_into_a_buffer_of_its_own_once_every_slot_is_held() {
    let pool = receive_pool();
    let held: Vec<_> = std::iter::from_fn(|| pool.try_acquire()).collect();
    assert_eq!(held.len(), RECEIVE_SLOT_COUNT);
    let buffer = received(&pool, &[1, 2, 3]);
    assert_eq!(buffer.data(), [1, 2, 3]);
    drop(held);
    assert_eq!(received(&pool, &[4]).data(), [4]);
}
