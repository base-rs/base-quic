// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use crate::random::MILLION;

const SECOND: Duration = Duration::from_secs(1);

fn link(configuration: LinkConfiguration) -> Link {
    Link::new(configuration, Random::new(1))
}

fn arrivals(fates: &[Fate]) -> Vec<Duration> {
    fates
        .iter()
        .filter_map(|fate| match fate {
            Fate::Delivered(arrival, _) => Some(*arrival),
            _ => None,
        })
        .collect()
}

#[test]
fn an_ideal_link_delivers_at_once() {
    let mut link = link(LinkConfiguration::IDEAL);
    assert_eq!(link.carry(1200, SECOND), Fate::Delivered(SECOND, None));
}

#[test]
fn a_delay_and_jitter_bound_the_arrival() {
    let delay = Duration::from_millis(10);
    let jitter = Duration::from_nanos(2);
    let mut link = link(LinkConfiguration {
        jitter,
        ..LinkConfiguration::delayed(delay)
    });
    let fates: Vec<Fate> = (0..100).map(|_| link.carry(100, SECOND)).collect();
    let arrivals = arrivals(&fates);
    assert_eq!(arrivals.len(), 100);
    assert!(arrivals.contains(&(SECOND + delay)));
    assert!(arrivals.contains(&(SECOND + delay + jitter)));
    assert!(
        arrivals
            .iter()
            .all(|arrival| (SECOND + delay..=SECOND + delay + jitter).contains(arrival))
    );
}

#[test]
fn loss_takes_its_share() {
    let mut always = link(LinkConfiguration {
        loss_per_million: MILLION,
        ..LinkConfiguration::IDEAL
    });
    assert_eq!(always.carry(100, SECOND), Fate::Lost);
    let mut some = link(LinkConfiguration {
        loss_per_million: MILLION / 10,
        ..LinkConfiguration::IDEAL
    });
    let lost = (0..10_000)
        .filter(|_| some.carry(100, SECOND) == Fate::Lost)
        .count();
    assert!((900..1100).contains(&lost), "{lost}");
}

#[test]
fn a_duplicate_has_its_own_jitter() {
    let jitter = Duration::from_millis(1);
    let mut link = link(LinkConfiguration {
        jitter,
        duplication_per_million: MILLION,
        ..LinkConfiguration::IDEAL
    });
    let mut differ = false;
    for _ in 0..100 {
        let Fate::Delivered(arrival, Some(copy)) = link.carry(100, SECOND) else {
            panic!("every datagram duplicated");
        };
        assert!(arrival <= SECOND + jitter && copy <= SECOND + jitter);
        differ |= arrival != copy;
    }
    assert!(differ);
}

#[test]
fn a_reordered_datagram_is_held_back() {
    let held = Duration::from_millis(5);
    let mut link = link(LinkConfiguration {
        reordering_per_million: MILLION,
        reordering_delay: held,
        ..LinkConfiguration::IDEAL
    });
    assert_eq!(
        link.carry(100, SECOND),
        Fate::Delivered(SECOND + held, None)
    );
}

#[test]
fn a_bottleneck_queues_at_its_rate_and_drops_when_full() {
    let mut link = link(LinkConfiguration {
        rate: NonZeroU64::new(1000),
        queue_size_limit: 250,
        ..LinkConfiguration::delayed(SECOND)
    });
    let millis = Duration::from_millis;
    // The first is sent in 100 ms; the second waits for it, holding 200 bytes; a third would make 300.
    assert_eq!(
        link.carry(100, SECOND),
        Fate::Delivered(SECOND + millis(1100), None)
    );
    assert_eq!(
        link.carry(100, SECOND),
        Fate::Delivered(SECOND + millis(1200), None)
    );
    assert_eq!(link.carry(100, SECOND), Fate::Dropped);
    // 50 ms on, the first is sent and the second half sent, so 150 bytes are held and 100 more fit.
    assert_eq!(
        link.carry(100, SECOND + millis(50)),
        Fate::Delivered(SECOND + millis(1300), None)
    );
    // Once the queue empties, a datagram is sent from when it arrives.
    assert_eq!(
        link.carry(100, SECOND * 3),
        Fate::Delivered(SECOND * 4 + millis(100), None)
    );
}

#[test]
fn transmission_rounds_its_time_up_and_its_size_down() {
    let rate = NonZeroU64::new(3).unwrap();
    assert_eq!(
        transmission_time(1, rate),
        Duration::from_nanos(333_333_334)
    );
    assert_eq!(
        transmission_size(Duration::from_nanos(333_333_334), rate),
        1
    );
    assert_eq!(
        transmission_size(Duration::from_nanos(333_333_333), rate),
        0
    );
    // Beyond 2⁶⁴ nanoseconds or bytes, each saturates.
    assert_eq!(
        transmission_time(usize::MAX, rate),
        Duration::from_nanos(u64::MAX)
    );
    assert_eq!(transmission_size(Duration::MAX, NonZeroU64::MAX), u64::MAX);
}

#[test]
fn every_datagram_meets_the_same_chances_under_another_configuration() {
    let jitter = Duration::from_millis(1);
    let mut lossless = link(LinkConfiguration {
        jitter,
        ..LinkConfiguration::IDEAL
    });
    let mut lossy = link(LinkConfiguration {
        jitter,
        loss_per_million: MILLION / 2,
        duplication_per_million: MILLION / 2,
        ..LinkConfiguration::IDEAL
    });
    let mut compared = 0;
    for _ in 0..100 {
        let Fate::Delivered(expected, None) = lossless.carry(100, SECOND) else {
            panic!("a lossless link delivers");
        };
        if let Fate::Delivered(arrival, _) = lossy.carry(100, SECOND) {
            assert_eq!(arrival, expected);
            compared += 1;
        }
    }
    assert!(compared > 0);
}

#[test]
fn a_seed_gives_the_same_fates_from_one_build_to_the_next() {
    let millis = Duration::from_millis;
    let mut link = Link::new(
        LinkConfiguration {
            delay: millis(10),
            jitter: millis(3),
            loss_per_million: MILLION / 4,
            duplication_per_million: MILLION / 2,
            reordering_per_million: MILLION / 4,
            reordering_delay: millis(7),
            rate: NonZeroU64::new(1_000_000),
            queue_size_limit: 3000,
        },
        Random::new(1),
    );
    let fates: Vec<Fate> = (0..12)
        .map(|index| link.carry(1200, millis(5 * index)))
        .collect();
    let at = Duration::from_nanos;
    let delivered = |arrival, copy: Option<u64>| Fate::Delivered(at(arrival), copy.map(at));
    assert_eq!(
        fates,
        [
            delivered(12_753_413, None),
            delivered(24_635_911, Some(18_071_007)),
            delivered(23_943_597, Some(21_205_534)),
            delivered(34_532_248, None),
            delivered(32_060_431, Some(34_131_050)),
            delivered(37_046_669, None),
            Fate::Lost,
            delivered(48_746_094, Some(47_774_273)),
            delivered(51_361_264, None),
            delivered(57_144_204, None),
            delivered(69_587_702, Some(63_054_177)),
            delivered(68_180_815, Some(66_411_074)),
        ]
    );
}
