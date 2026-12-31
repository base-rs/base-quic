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
