// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Handshakes between base-quic's peers over impaired links. Without loss recovery, which is Q5, a lost or reordered flight ends a handshake by its peers' timeouts, so these check only that every run ends as a handshake may, and record the outcomes.

mod support;

use base_quic::endpoint::AddressValidation;
use base_quic_simulator::{Fate, LinkConfiguration, MILLION, Record};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use support::*;

/// What 32 runs over a configuration gave: how many of the clients completed their handshakes, and whether any datagram arrived before one sent ahead of it on its link.
struct Runs {
    completed_count: usize,
    reordered: bool,
}

/// Whether a datagram of `trace` arrived before one sent ahead of it on its link.
fn reordered(trace: &[Record]) -> bool {
    let mut latest: HashMap<(usize, SocketAddr), Duration> = HashMap::new();
    trace.iter().any(|record| {
        let Some(Fate::Delivered(arrival, _)) = record.fate else {
            return false;
        };
        let latest = latest.entry((record.from, record.to)).or_default();
        let overtook = arrival < *latest;
        *latest = (*latest).max(arrival);
        overtook
    })
}

/// Runs base-quic's peers from each of 32 seeds over links of `configuration`, checking that each ends established and confirmed or closed by its timeout.
fn runs(configuration: LinkConfiguration) -> Runs {
    let mut completed_count = 0;
    let mut any_reordered = false;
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
        completed_count += usize::from(client.connection.is_handshake_confirmed());
        any_reordered |= reordered(simulation.network.trace());
    }
    eprintln!("{completed_count} of 32 handshakes completed over {configuration:?}");
    Runs {
        completed_count,
        reordered: any_reordered,
    }
}

#[test]
fn every_handshake_completes_when_datagrams_are_only_duplicated() {
    let runs = runs(LinkConfiguration {
        duplication_per_million: MILLION / 2,
        ..LinkConfiguration::delayed(Duration::from_millis(10))
    });
    assert_eq!(runs.completed_count, 32);
    assert!(!runs.reordered);
}

#[test]
fn handshakes_end_as_they_may_when_datagrams_are_lost() {
    let runs = runs(LinkConfiguration {
        loss_per_million: MILLION / 10,
        ..LinkConfiguration::delayed(Duration::from_millis(10))
    });
    // Without loss recovery, some complete and some don't; the seeds are fixed, so which is too.
    assert!(
        (1..32).contains(&runs.completed_count),
        "{}",
        runs.completed_count
    );
    assert!(!runs.reordered);
}

#[test]
fn handshakes_end_as_they_may_when_datagrams_are_reordered() {
    let runs = runs(LinkConfiguration {
        jitter: Duration::from_millis(5),
        reordering_per_million: MILLION / 5,
        reordering_delay: Duration::from_millis(15),
        ..LinkConfiguration::delayed(Duration::from_millis(10))
    });
    assert!(
        (1..32).contains(&runs.completed_count),
        "{}",
        runs.completed_count
    );
    assert!(runs.reordered);
}
