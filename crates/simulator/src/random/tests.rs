// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;

#[test]
fn a_seed_gives_its_own_sequence_every_time() {
    let first: Vec<u64> = (0..4)
        .scan(Random::new(1), |random, _| Some(random.next_u64()))
        .collect();
    let again: Vec<u64> = (0..4)
        .scan(Random::new(1), |random, _| Some(random.next_u64()))
        .collect();
    let other: Vec<u64> = (0..4)
        .scan(Random::new(2), |random, _| Some(random.next_u64()))
        .collect();
    assert_eq!(first, again);
    assert_ne!(first, other);
    // SplitMix64's first output for seed 0, as its reference implementation gives.
    assert_eq!(Random::new(0).next_u64(), 0xe220_a839_7b1d_cdaf);
}

#[test]
fn chances_are_never_always_and_about_right_between() {
    let mut random = Random::new(3);
    assert!((0..1000).all(|_| !random.chance(0)));
    assert!((0..1000).all(|_| random.chance(MILLION)));
    let count = (0..100_000).filter(|_| random.chance(250_000)).count();
    assert!((24_000..26_000).contains(&count), "{count}");
}

#[test]
fn a_chance_draws_whatever_its_probability() {
    let mut never = Random::new(4);
    let mut always = Random::new(4);
    never.chance(0);
    always.chance(MILLION);
    assert_eq!(never, always);
}

#[test]
fn durations_reach_both_ends_and_no_further() {
    let mut random = Random::new(5);
    assert_eq!(random.up_to(Duration::ZERO), Duration::ZERO);
    let limit = Duration::from_nanos(3);
    let drawn: Vec<Duration> = (0..1000).map(|_| random.up_to(limit)).collect();
    assert!(drawn.iter().all(|&duration| duration <= limit));
    assert!(drawn.contains(&Duration::ZERO));
    assert!(drawn.contains(&limit));
    // A limit beyond 2⁶⁴ nanoseconds is taken as that many, rather than overflowing.
    assert!(random.up_to(Duration::MAX) <= Duration::from_nanos(u64::MAX));
}

#[test]
fn a_fork_has_a_sequence_of_its_own() {
    let mut random = Random::new(6);
    let mut fork = random.fork();
    assert_ne!(fork.next_u64(), random.next_u64());
}

#[test]
fn it_fills_any_size_from_the_sequence() {
    let mut random = Random::new(7);
    let mut bytes = [0; 11];
    random.fill(&mut bytes);
    let mut expected = Random::new(7);
    let first = expected.next_u64().to_le_bytes();
    let second = expected.next_u64().to_le_bytes();
    assert_eq!(bytes[..8], first);
    assert_eq!(bytes[8..], second[..3]);
}

#[test]
fn a_chance_happens_when_its_draw_is_below_its_probability() {
    for seed in 0..100 {
        let draw = (Random::new(seed).next_u64() % u64::from(MILLION)) as u32;
        assert!(!Random::new(seed).chance(draw));
        assert!(Random::new(seed).chance(draw + 1));
    }
}
