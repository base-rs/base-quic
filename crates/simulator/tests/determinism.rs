// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A seed fixes a run's schedule and outcome, whoever its peers are and whatever its links do.

mod support;

use base_quic_simulator::{LinkConfiguration, MILLION};
use std::num::NonZeroU64;
use std::time::Duration;
use support::*;

/// Links that do a little of everything: delay and jitter, loss, duplication, reordering, and a bottleneck that queues and drops.
const CHAOTIC: LinkConfiguration = LinkConfiguration {
    delay: Duration::from_millis(10),
    jitter: Duration::from_millis(3),
    loss_per_million: MILLION / 30,
    duplication_per_million: MILLION / 30,
    reordering_per_million: MILLION / 20,
    reordering_delay: Duration::from_millis(7),
    rate: NonZeroU64::new(1_000_000),
    queue_size_limit: 6_000,
};

#[test]
fn a_seed_gives_the_same_run_every_time() {
    for pairing in PAIRINGS {
        for configuration in [LinkConfiguration::IDEAL, CHAOTIC] {
            let first = run(7, pairing, configuration);
            let again = run(7, pairing, configuration);
            assert!(!first.trace.is_empty());
            assert!(!first.identifiers.is_empty());
            assert_eq!(first, again, "{pairing:?} over {configuration:?}");
        }
    }
}

#[test]
fn seeds_give_runs_of_their_own() {
    for pairing in PAIRINGS {
        let first = run(7, pairing, CHAOTIC);
        let other = run(8, pairing, CHAOTIC);
        assert_ne!(first.trace, other.trace, "{pairing:?}");
    }
}
