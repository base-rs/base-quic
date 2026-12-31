// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Handshakes between base-quic's peers over impaired links. Without loss recovery, which is Q5, a lost or reordered flight ends a handshake by its peers' timeouts, so these check only that every run ends as a handshake may, and record the outcomes.

mod support;

use base_quic::endpoint::AddressValidation;
use base_quic_simulator::{LinkConfiguration, MILLION};
use std::time::Duration;
use support::*;

/// Runs base-quic's peers from each of 32 seeds over links of `configuration`, checking that each ends established and confirmed or closed by its timeout, and returns how many of the clients completed their handshakes.
fn completed_count(configuration: LinkConfiguration) -> usize {
    let mut completed = 0;
    for seed in 0..32 {
        let (mut simulation, credentials, mut random) = simulation(seed, 1, configuration);
        let mut client = client(&credentials, &mut random);
        let mut server = server(&credentials, &mut random, AddressValidation::Always);
        finish(&mut simulation, &mut [&mut server, &mut client]);
        assert!(
            ended_well(&client.connection),
            "seed {seed}: {}",
            finished(&client.connection)
        );
        for connection in server
            .connections()
            .chain(server.closed.iter().map(|connection| &**connection))
        {
            assert!(
                ended_well(connection),
                "seed {seed}: {}",
                finished(connection)
            );
        }
        completed += usize::from(client.connection.is_handshake_confirmed());
    }
    eprintln!("{completed} of 32 handshakes completed over {configuration:?}");
    completed
}

#[test]
fn every_handshake_completes_when_datagrams_are_only_duplicated() {
    let configuration = LinkConfiguration {
        duplication_per_million: MILLION / 2,
        ..LinkConfiguration::delayed(Duration::from_millis(10))
    };
    assert_eq!(completed_count(configuration), 32);
}

#[test]
fn handshakes_end_as_they_may_when_datagrams_are_lost() {
    completed_count(LinkConfiguration {
        loss_per_million: MILLION / 10,
        ..LinkConfiguration::delayed(Duration::from_millis(10))
    });
}

#[test]
fn handshakes_end_as_they_may_when_datagrams_are_reordered() {
    completed_count(LinkConfiguration {
        jitter: Duration::from_millis(5),
        reordering_per_million: MILLION / 5,
        reordering_delay: Duration::from_millis(15),
        ..LinkConfiguration::delayed(Duration::from_millis(10))
    });
}
