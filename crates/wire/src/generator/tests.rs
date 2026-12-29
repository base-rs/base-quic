// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{
    BATCH_LENGTH, ClockBehind, ConnectionIdGenerator, GeneratorError, IssueError, NonceSequence,
    Prepared, Remaining, TICK_BITS, mix, random_key,
};
use crate::{
    Codepoint, ConnectionId, ConnectionIdCodec, ConnectionIdCodecs, RandomSource,
    RoutingConfiguration, ServerId, ServerIdProtection, is_unroutable, random::tests::Sequence,
};
use core::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};

const EPOCH: Duration = ConnectionIdGenerator::EPOCH;
const KEY: ServerIdProtection = ServerIdProtection::Encrypted([0x42; 16]);

fn codec(
    server_id_size: usize,
    nonce_size: usize,
    server_use_size: usize,
    protection: ServerIdProtection,
) -> ConnectionIdCodec {
    ConnectionIdCodec::new(RoutingConfiguration {
        codepoint: Codepoint::new(3).unwrap(),
        server_id_size,
        nonce_size,
        server_use_size,
        self_described_size: false,
        protection,
    })
    .unwrap()
}

/// The wall-clock time `seconds` and `millis` after the epoch.
fn at(seconds: u64, millis: u64) -> Duration {
    EPOCH + Duration::from_secs(seconds) + Duration::from_millis(millis)
}

/// The tick a time-prefixed nonce of `tick_bits` bits carries, unmasked with the count after it.
fn tick_of(nonce: &[u8], tick_bits: u32) -> u64 {
    let head_bits = (8 * nonce.len() as u32).min(1 + tick_bits + 63);
    let count_bits = head_bits - 1 - tick_bits;
    let mut bytes = [0u8; 16];
    let size = head_bits as usize / 8;
    bytes[16 - size..].copy_from_slice(&nonce[..size]);
    let head = u128::from_be_bytes(bytes);
    let count = (head & ((1 << count_bits) - 1)) as u64;
    ((head >> count_bits) as u64 ^ mix(count)) & ((1 << tick_bits) - 1)
}

/// A generator past its first tick's start, which it reports in the returned time.
fn started(
    codec: &ConnectionIdCodec,
    server_id: ServerId,
    time: Duration,
    random: &mut Sequence,
) -> (ConnectionIdGenerator, Duration) {
    let mut generator = ConnectionIdGenerator::new(codec.clone(), server_id, time, random).unwrap();
    match generator.issue(
        &[0; 4][..codec.configuration().server_use_size],
        time,
        random,
    ) {
        Err(IssueError::NotBefore(start)) => (generator, start),
        other => panic!("a time-prefixed generator waits for its tick, not {other:?}"),
    }
}

#[test]
fn the_permutation_is_a_bijection() {
    for bits in [2, 3, 8, 13, 16] {
        let sequence = NonceSequence::new([5; 16], bits);
        let outputs: BTreeSet<u64> = (0..1 << bits)
            .map(|value| sequence.permute(value))
            .collect();
        assert_eq!(outputs.len(), 1 << bits);
        assert!(outputs.iter().all(|&output| output < 1 << bits));
    }
    // Different keys give different orders, and the order is not the counter's.
    let first = NonceSequence::new([1; 16], 16);
    let second = NonceSequence::new([2; 16], 16);
    let first: Vec<u64> = (0..16).map(|value| first.permute(value)).collect();
    let second: Vec<u64> = (0..16).map(|value| second.permute(value)).collect();
    assert_ne!(first, second);
    assert_ne!(first, (0..16).collect::<Vec<u64>>());
}

#[test]
fn nonces_run_out_after_every_count() {
    let mut sequence = NonceSequence::new([9; 16], 4);
    let mut random = Sequence(3);
    let mut seen = BTreeSet::new();
    for issued in 0..16 {
        assert_eq!(sequence.remaining(EPOCH), Remaining::Count(16 - issued));
        let mut nonce = [0u8; 4];
        sequence.next(&mut nonce, EPOCH, &mut random).unwrap();
        assert!(seen.insert(nonce));
    }
    let mut nonce = [0xaau8; 4];
    assert_eq!(
        sequence.next(&mut nonce, EPOCH, &mut random),
        Err(IssueError::Exhausted)
    );
    assert_eq!(nonce, [0xaa; 4], "nothing is written");
    assert_eq!(sequence.remaining(EPOCH), Remaining::Count(0));
}

#[test]
fn issues_distinct_routable_identifiers() {
    let mut random = Sequence(0x1234_5678_9abc_def0);
    for protection in [KEY, ServerIdProtection::ClearText] {
        for (nonce_size, server_use_size) in [(6, 0), (7, 0), (8, 2), (12, 4), (16, 0)] {
            let codec = codec(3, nonce_size, server_use_size, protection);
            let server_id = ServerId::new(&[7, 8, 9]).unwrap();
            let timed = protection == KEY && nonce_size >= 8;
            let time = at(1000, 500);
            let (mut generator, time) = if timed {
                started(&codec, server_id, time, &mut random)
            } else {
                let generator =
                    ConnectionIdGenerator::new(codec.clone(), server_id, time, &mut random)
                        .unwrap();
                (generator, time)
            };
            assert_eq!(generator.server_id(), server_id);
            assert_eq!(generator.codec().plaintext_size(), 3 + nonce_size);
            let remaining = |issued: u64| {
                if timed {
                    Remaining::Time(EPOCH + Duration::from_secs(1 << 32) - time)
                } else {
                    Remaining::Count((1u64 << (8 * nonce_size.min(8) - 1)) - issued)
                }
            };
            assert_eq!(generator.remaining(time), remaining(0));
            let mut codecs = ConnectionIdCodecs::new();
            codecs.insert(codec.clone());
            let mut identifiers = BTreeSet::new();
            let mut first_octets = BTreeSet::new();
            let server_use = [0x5a; 4];
            for _ in 0..512 {
                let identifier = generator
                    .issue(&server_use[..server_use_size], time, &mut random)
                    .unwrap();
                assert_eq!(identifier.len(), codec.connection_id_size());
                assert_eq!(codecs.server_id(&identifier), Some(server_id));
                assert_eq!(
                    codecs.connection_id_size(&identifier),
                    Some(identifier.len())
                );
                let plaintext = codec.decode(&identifier).unwrap();
                let nonce = plaintext.nonce();
                assert_eq!(nonce[0] & 0x80, 0, "the high bit is a router's");
                if timed {
                    assert_eq!(
                        tick_of(nonce, TICK_BITS),
                        1001,
                        "the second after the start"
                    );
                }
                assert!(identifiers.insert(nonce.to_vec()));
                first_octets.insert(identifier[0]);
            }
            if !timed {
                assert_eq!(generator.remaining(time), remaining(512));
            }
            assert_eq!(
                first_octets.len(),
                32,
                "the first octet's low bits are random"
            );
            let debug = format!("{generator:?}");
            assert!(debug.contains("count: 512"), "{debug}");
            assert_eq!(debug.contains("tick: Some(1001)"), timed, "{debug}");
        }
    }
}

#[test]
fn bytes_beyond_the_tick_and_count_are_random() {
    let mut random = Sequence(41);
    let codec = codec(3, 16, 0, KEY);
    let (mut generator, time) = started(
        &codec,
        ServerId::new(&[1, 2, 3]).unwrap(),
        at(5, 0),
        &mut random,
    );
    let tails: BTreeSet<Vec<u8>> = (0..64)
        .map(|_| {
            let identifier = generator.issue(&[], time, &mut random).unwrap();
            codec.decode(&identifier).unwrap().nonce()[12..].to_vec()
        })
        .collect();
    assert_eq!(tails.len(), 64);
}

#[test]
fn checks_sizes_and_the_clock() {
    let mut random = Sequence(77);
    let codec_without_tick = codec(2, 6, 1, ServerIdProtection::ClearText);
    let server_id = ServerId::new(&[1, 2]).unwrap();
    assert_eq!(
        ConnectionIdGenerator::new(
            codec_without_tick.clone(),
            ServerId::new(&[1]).unwrap(),
            EPOCH,
            &mut random
        )
        .err(),
        Some(GeneratorError::ServerIdSize)
    );
    // Nonces shorter than 6 bytes carry no tick, and could be used up by anyone who can make the server issue them.
    for (nonce_size, protection, refused) in [
        (4, ServerIdProtection::ClearText, true),
        (5, ServerIdProtection::ClearText, true),
        (5, KEY, true),
        (6, KEY, false),
    ] {
        let made = ConnectionIdGenerator::new(
            codec(2, nonce_size, 0, protection),
            server_id,
            EPOCH,
            &mut random,
        );
        assert_eq!(
            made.err() == Some(GeneratorError::NonceSize),
            refused,
            "{nonce_size} {protection:?}"
        );
    }
    // Without a tick the clock is not read, so a clock before the epoch is accepted.
    let before = EPOCH - Duration::from_secs(1);
    let mut generator =
        ConnectionIdGenerator::new(codec_without_tick, server_id, before, &mut random).unwrap();
    assert_eq!(
        generator.issue(&[], before, &mut random),
        Err(IssueError::ServerUseSize)
    );
    assert!(generator.issue(&[0], before, &mut random).is_ok());
    // Every count used, and none prepared.
    generator.nonces.next = 1 << generator.nonces.bits;
    generator.prepared = Prepared::NONE;
    assert_eq!(
        generator.issue(&[0], before, &mut random),
        Err(IssueError::Exhausted)
    );
    // A clock before the epoch is wrong, as on a host started without a real-time clock, and would repeat ticks.
    assert_eq!(
        ConnectionIdGenerator::new(codec(2, 8, 0, KEY), server_id, before, &mut random).err(),
        Some(GeneratorError::Clock)
    );
    assert_eq!(
        format!("{}", GeneratorError::ServerIdSize),
        "server identifier is not the configuration's size"
    );
    assert_eq!(
        format!("{}", GeneratorError::NonceSize),
        "nonces are shorter than 6 bytes"
    );
    assert_eq!(
        format!("{}", GeneratorError::Clock),
        "wall clock is before the nonce epoch"
    );
    assert_eq!(
        format!("{}", IssueError::NotBefore(at(2, 0))),
        "the generator's tick begins 1767225602 seconds after the Unix epoch"
    );
    assert_eq!(
        format!("{}", IssueError::Exhausted),
        "every nonce of the configuration is used"
    );
    assert_eq!(
        format!("{}", IssueError::ServerUseSize),
        "server's bytes are not the configuration's size"
    );
}

#[test]
fn the_default_configuration_carries_a_tick() {
    let configuration = RoutingConfiguration::encrypted(Codepoint::new(1).unwrap(), [7; 16]);
    let codec = ConnectionIdCodec::new(configuration).unwrap();
    assert_eq!(codec.connection_id_size(), 12);
    let mut random = Sequence(8);
    let (mut generator, time) = started(
        &codec,
        ServerId::new(&[0, 0, 1]).unwrap(),
        at(9, 999),
        &mut random,
    );
    assert_eq!(time, at(10, 0));
    let identifier = generator.issue(&[], time, &mut random).unwrap();
    assert_eq!(
        tick_of(codec.decode(&identifier).unwrap().nonce(), TICK_BITS),
        10
    );
}

/// An instance restarted within the second it started in, or the one after, never shares a tick with an instance that issued before it: each waits for the second after its start.
#[test]
fn a_restart_in_the_same_second_takes_a_later_tick() {
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(11);
    let nonces = |generator: &mut ConnectionIdGenerator, time, random: &mut Sequence| {
        (0..1000)
            .map(|_| {
                let identifier = generator.issue(&[], time, random).unwrap();
                codec.decode(&identifier).unwrap().nonce().to_vec()
            })
            .collect::<BTreeSet<Vec<u8>>>()
    };
    // The first starts at 100.2 s and issues from 101 s; it fails at 101.3 s, and its replacement starts at 101.4 s.
    let (mut first, start) = started(&codec, server_id, at(100, 200), &mut random);
    assert_eq!(start, at(101, 0));
    assert_eq!(
        first.issue(&[], at(100, 999), &mut random),
        Err(IssueError::NotBefore(start))
    );
    let before = nonces(&mut first, at(101, 300), &mut random);
    let (mut second, restart) = started(&codec, server_id, at(101, 400), &mut random);
    assert_eq!(restart, at(102, 0));
    let after = nonces(&mut second, restart, &mut random);
    assert!(before.iter().all(|nonce| tick_of(nonce, TICK_BITS) == 101));
    assert!(after.iter().all(|nonce| tick_of(nonce, TICK_BITS) == 102));
    assert!(before.is_disjoint(&after));
    // An instance whose source repeats, such as a simulation reusing its seed, at the same time repeats every nonce: the source must be unpredictable and differ per instance.
    let replay = |seed| {
        let mut random = Sequence(seed);
        let (mut generator, start) = started(&codec, server_id, at(100, 200), &mut random);
        nonces(&mut generator, start, &mut random)
    };
    assert_eq!(replay(3), replay(3));
}

/// Two instances on the same tick, as generators live at the same time can be, or one whose clock stepped back onto a tick an earlier instance issued under, have only their random permutation keys between them: their nonces coincide as two independent random permutations of the count do, `n₁ n₂ / 2^bits` in expectation, rather than all at once. This checks that rate through generators whose count is cut to 12 bits.
#[test]
fn instances_on_one_tick_collide_only_at_the_random_rate() {
    const BITS: u32 = 12;
    const ISSUED: u64 = 64;
    const TRIALS: u32 = 400;
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(0xdead_beef_cafe_f00d);
    let mut collisions = 0u32;
    for _ in 0..TRIALS {
        // The first instance's clock stepped back 100 s, so that it issues ahead of the clock on the tick the second then takes.
        let issue = |random: &mut Sequence, early: Duration| {
            let (mut generator, start) = started(&codec, server_id, at(500, 0), random);
            // The count is cut, and the key is the one the generator drew.
            generator.nonces.bits = BITS;
            (0..ISSUED)
                .map(|_| {
                    let identifier = generator.issue(&[], start - early, random).unwrap();
                    codec.decode(&identifier).unwrap().nonce().to_vec()
                })
                .collect::<BTreeSet<Vec<u8>>>()
        };
        let first = issue(&mut random, Duration::from_secs(100));
        let second = issue(&mut random, Duration::ZERO);
        collisions += first.intersection(&second).count() as u32;
    }
    // The expectation is 64 × 64 / 4096 = 1 a trial; over 400 trials the mean's standard deviation is 0.05.
    let mean = f64::from(collisions) / f64::from(TRIALS);
    assert!(
        (0.75..1.25).contains(&mean),
        "mean collisions a trial {mean}"
    );
}

/// When a tick's counts run out, the generator moves to the current second, or waits for the next tick if the clock has not passed it, drawing a new key each time: otherwise the c-th nonces of successive ticks would differ only in the tick, a relationship an observer pairing them by issue order could use.
#[test]
fn renews_its_tick_when_the_count_runs_out() {
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(21);
    let (mut generator, start) = started(&codec, server_id, at(40, 0), &mut random);
    generator.nonces = NonceSequence::timed(random_key(&mut random), 4, 41, TICK_BITS, at(40, 0));
    let mut seen = BTreeSet::new();
    let mut counts = Vec::new();
    let mut issue = |generator: &mut ConnectionIdGenerator, time, random: &mut Sequence| {
        let identifier = generator.issue(&[], time, random)?;
        let nonce = codec.decode(&identifier).unwrap().nonce().to_vec();
        let tick = tick_of(&nonce, TICK_BITS);
        counts.push(u32::from_be_bytes(nonce[4..].try_into().unwrap()) & 0x7fff_ffff);
        assert!(seen.insert(nonce), "a nonce repeats");
        Ok::<u64, IssueError>(tick)
    };
    for _ in 0..16 {
        assert_eq!(issue(&mut generator, start, &mut random), Ok(41));
    }
    // Sixteen identifiers in one second use the tick, so the next waits for second 42.
    assert_eq!(
        issue(&mut generator, at(41, 900), &mut random),
        Err(IssueError::NotBefore(at(42, 0)))
    );
    for _ in 0..16 {
        assert_eq!(issue(&mut generator, at(42, 0), &mut random), Ok(42));
    }
    // A clock already past the next tick moves straight to its second.
    for _ in 0..16 {
        assert_eq!(issue(&mut generator, at(45, 200), &mut random), Ok(45));
    }
    // The tick after the last, within a second of the clock, is waited for.
    assert_eq!(
        issue(&mut generator, at(45, 900), &mut random),
        Err(IssueError::NotBefore(at(46, 0)))
    );
    assert_eq!(issue(&mut generator, at(46, 0), &mut random), Ok(46));
    assert_eq!(generator.clock_behind(), ClockBehind::default());
    // A clock stepped back below the epoch is issued on, on the tick after the last.
    for _ in 0..15 {
        assert_eq!(issue(&mut generator, at(46, 0), &mut random), Ok(46));
    }
    assert_eq!(
        issue(&mut generator, EPOCH - Duration::from_secs(1), &mut random),
        Ok(47)
    );
    assert_eq!(
        generator.clock_behind(),
        ClockBehind {
            count: 1,
            largest: Duration::from_secs(48)
        }
    );
    // Each full tick permutes its counts in another order, under its own key; two orders of 16 agree by chance once in 16!.
    let orders: Vec<&[u32]> = counts.chunks(16).take(3).collect();
    for order in &orders {
        let mut sorted = order.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..16).collect::<Vec<u32>>());
    }
    assert_ne!(orders[0], orders[1]);
    assert_ne!(orders[1], orders[2]);
}

/// Prepared in batches, a generator's nonces are the ones it writes one at a time, with and without a tick, and so are its counts left.
#[test]
fn batches_issue_the_nonces_of_one_at_a_time() {
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    for (codec, time) in [
        (codec(3, 8, 1, KEY), at(41, 0)),
        (codec(3, 8, 0, ServerIdProtection::ClearText), EPOCH),
    ] {
        // The same source, so the same permutation key and tick.
        let make = || {
            ConnectionIdGenerator::new(codec.clone(), server_id, at(40, 0), &mut Sequence(5))
                .unwrap()
        };
        let (mut batched, mut single) = (make(), make());
        let server_use = &[0x44][..codec.configuration().server_use_size];
        // Part of a batch is left at the end.
        for issued in 0..3 * BATCH_LENGTH + 3 {
            let identifier = batched.issue(server_use, time, &mut Sequence(9)).unwrap();
            assert_eq!(
                &identifier[identifier.len() - server_use.len()..],
                server_use
            );
            let mut nonce = [0u8; 8];
            single
                .nonces
                .next(&mut nonce, time, &mut Sequence(9))
                .unwrap();
            assert_eq!(
                codec.decode(&identifier).unwrap().nonce(),
                nonce,
                "{issued}"
            );
            if batched.nonces.ticks.is_none() {
                assert_eq!(batched.remaining(time), single.remaining(time));
            }
        }
        assert_eq!(
            format!("{batched:?}").split("count: ").nth(1),
            format!("{single:?}").split("count: ").nth(1)
        );
    }
}

/// Prepared identifiers wait for their tick: a clock read before it issues one at a time from the counts after them, and when that renews the tick, they are dropped, so that no identifier of an earlier tick follows one of a later.
#[test]
fn prepared_identifiers_wait_for_their_tick() {
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(57);
    let (mut generator, start) = started(&codec, server_id, at(40, 0), &mut random);
    generator.nonces = NonceSequence::timed(random_key(&mut random), 4, 41, TICK_BITS, at(40, 0));
    let mut seen = BTreeSet::new();
    let mut ticks = Vec::new();
    let mut issue = |generator: &mut ConnectionIdGenerator, time, random: &mut Sequence| {
        let identifier = generator.issue(&[], time, random).unwrap();
        let nonce = codec.decode(&identifier).unwrap().nonce().to_vec();
        ticks.push(tick_of(&nonce, TICK_BITS));
        assert!(seen.insert(nonce), "a nonce repeats");
    };
    // The first prepares eight, and issues one.
    issue(&mut generator, start, &mut random);
    assert_eq!(generator.prepared.length(), BATCH_LENGTH - 1);
    // Hours back, the clock reads before the tick: the counts after the prepared ones are issued, then the tick renews.
    let back = start - Duration::from_secs(7200);
    for _ in 0..9 {
        issue(&mut generator, back, &mut random);
    }
    assert_eq!(generator.prepared.length(), 0);
    assert_eq!(generator.clock_behind().count, 9);
    for _ in 0..2 * BATCH_LENGTH {
        issue(&mut generator, at(50, 0), &mut random);
    }
    assert_eq!(ticks.iter().filter(|&&tick| tick == 41).count(), 9);
    assert!(ticks[9..].iter().all(|&tick| tick > 41), "{ticks:?}");
    assert!(ticks.is_sorted());
}

/// Prepared identifiers are dropped when the counts after them run out and renew the tick, even when the new tick waits: a reading late by less than a second.
#[test]
fn a_renewal_that_waits_drops_prepared_identifiers() {
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(57);
    let (mut generator, _) = started(&codec, server_id, at(40, 0), &mut random);
    generator.nonces = NonceSequence::timed(random_key(&mut random), 4, 41, TICK_BITS, at(40, 0));
    let mut ticks = Vec::new();
    let mut issue = |generator: &mut ConnectionIdGenerator, time, random: &mut Sequence| {
        let identifier = generator.issue(&[], time, random)?;
        let nonce = codec.decode(&identifier).unwrap().nonce().to_vec();
        ticks.push(tick_of(&nonce, TICK_BITS));
        Ok::<_, IssueError>(())
    };
    issue(&mut generator, at(41, 0), &mut random).unwrap();
    for _ in 0..BATCH_LENGTH {
        issue(&mut generator, at(40, 500), &mut random).unwrap();
    }
    assert_eq!(generator.prepared.length(), BATCH_LENGTH - 1);
    assert_eq!(
        issue(&mut generator, at(40, 500), &mut random),
        Err(IssueError::NotBefore(at(42, 0)))
    );
    assert_eq!(generator.prepared.length(), 0);
    let _ = format!("{generator:?}");
    issue(&mut generator, at(39, 0), &mut random).unwrap();
    issue(&mut generator, at(41, 0), &mut random).unwrap();
    assert_eq!(ticks[..9], [41; 9]);
    assert!(ticks[9..].iter().all(|&tick| tick == 42), "{ticks:?}");
}

/// Random runs of readings, forward and back, and issues, on small ticks and counts, keep the generator's promises: unique nonces, ticks that never decrease, a wait only for a later time, identifiers counted as issued behind the clock exactly when their tick starts more than a second after the reading, and counts in `Debug` and `remaining` that are those issued.
#[test]
fn random_readings_keep_the_generators_promises() {
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    for seed in 1..=3000_u64 {
        let mut choices = Sequence(seed);
        let mut choice = || {
            let mut byte = [0];
            choices.fill(&mut byte);
            byte[0]
        };
        let timed = seed % 3 != 0;
        let (nonce_size, server_use_size) = if timed {
            (8, usize::from(choice() % 2))
        } else {
            (6, 1)
        };
        let codec = codec(3, nonce_size, server_use_size, KEY);
        let server_use = &[0x5a][..server_use_size];
        let bits = u32::from(choice() % 5);
        let mut random = Sequence(seed.wrapping_mul(0x9e37_79b9) | 1);
        let mut generator =
            ConnectionIdGenerator::new(codec.clone(), server_id, at(40, 0), &mut random).unwrap();
        generator.nonces = if timed {
            NonceSequence::timed(random_key(&mut random), bits, 41, TICK_BITS, at(40, 0))
        } else {
            NonceSequence::new(random_key(&mut random), bits)
        };
        let mut time = at(40, 0);
        let mut seen = BTreeSet::new();
        let mut last_tick = 0;
        // Per tick, or for all without one, those issued.
        let mut issued: BTreeMap<u64, u64> = BTreeMap::new();
        for _ in 0..60 {
            let step = Duration::from_millis(250 * u64::from(choice() % 12));
            time = if choice() % 4 == 0 {
                time.saturating_sub(step)
            } else {
                time + step
            };
            for _ in 0..choice() % 12 {
                let behind = generator.clock_behind().count;
                match generator.issue(server_use, time, &mut random) {
                    Ok(identifier) => {
                        let nonce = codec.decode(&identifier).unwrap().nonce().to_vec();
                        let tick = if timed { tick_of(&nonce, TICK_BITS) } else { 0 };
                        assert!(seen.insert(nonce), "seed {seed}: a nonce repeats");
                        assert!(tick >= last_tick, "seed {seed}: a tick decreases");
                        last_tick = tick;
                        // A tick not yet issued on is chosen within a second before its start, and waited for unless the reading is more than a second older.
                        let first_on_tick = issued.get(&tick).copied().unwrap_or(0) == 0;
                        let ahead = EPOCH + Duration::from_secs(tick);
                        assert!(
                            !timed
                                || !first_on_tick
                                || time >= ahead
                                || ahead - time > Duration::from_secs(1),
                            "seed {seed}: issued without waiting"
                        );
                        *issued.entry(tick).or_default() += 1;
                        let start = EPOCH + Duration::from_secs(tick);
                        let counted = generator.clock_behind().count - behind;
                        let late = timed && start.saturating_sub(time) > Duration::from_secs(1);
                        assert_eq!(counted, u64::from(late), "seed {seed}: behind the clock");
                    }
                    Err(IssueError::NotBefore(start)) => {
                        let tick = generator.nonces.ticks.map(|ticks| ticks.tick);
                        assert!(
                            tick.is_some_and(|tick| start == EPOCH + Duration::from_secs(tick)
                                && !issued.contains_key(&tick))
                                && start > time
                                && start - time <= Duration::from_secs(2),
                            "seed {seed}: a wait for {start:?} at {time:?}"
                        );
                    }
                    Err(IssueError::Exhausted) => assert!(
                        !timed && issued.get(&0) == Some(&(1 << bits)),
                        "seed {seed}: run out early"
                    ),
                    Err(error) => panic!("seed {seed}: {error:?}"),
                }
                let tick = generator.nonces.ticks.map_or(0, |ticks| ticks.tick);
                let count = issued.get(&tick).copied().unwrap_or(0);
                let shown = format!("{generator:?}");
                assert!(
                    shown.contains(&format!("count: {count},")),
                    "seed {seed}: {shown}"
                );
                if !timed {
                    assert_eq!(
                        generator.remaining(time),
                        Remaining::Count((1 << bits) - count)
                    );
                }
            }
        }
    }
}

/// SplitMix64's finaliser, which masks the tick, is the published one: the first output of SplitMix64 seeded with zero.
#[test]
fn the_mask_is_splitmix64() {
    assert_eq!(mix(0x9e37_79b9_7f4a_7c15), 0xe220_a839_7b1d_cdaf);
}

/// The layout of time-prefixed nonces is a contract between versions issuing under one server identifier and key, since an upgrade is a restart, so these fixed keys, ticks and counts pin it: a change to the epoch, the tick, the mask, the permutation or the layout fails here, and needs a new key.
#[test]
fn time_prefixed_nonces_keep_their_layout() {
    let tick = 0x0123_4567;
    let time = EPOCH + Duration::from_secs(tick);
    assert_eq!(time, Duration::from_secs(1_767_225_600 + 0x0123_4567));
    let mut issued = Vec::new();
    for (size, bits) in [(8, 31), (12, 63), (16, 63)] {
        let mut sequence = NonceSequence::timed([0x24; 16], bits, tick, TICK_BITS, time);
        let mut random = Sequence(1);
        for _ in 0..2 {
            let mut nonce = [0u8; 16];
            sequence
                .next(&mut nonce[..size], time, &mut random)
                .unwrap();
            assert_eq!(tick_of(&nonce[..size], TICK_BITS), tick);
            issued.push(hex(&nonce[..size]));
        }
    }
    assert_eq!(
        issued,
        [
            "3dc4850cb5fd2b7c",
            "4c7761c9c8856de4",
            "7ff42e367f25cbbe92f8ba0c",
            "6793e5014c7c9adae46423e0",
            // The bytes after the first twelve are random.
            "7ff42e367f25cbbe92f8ba0c41412925",
            "6793e5014c7c9adae46423e06501710d",
        ]
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Ticks run out 2^32 seconds after the epoch, in 2162, and the generator then reports exhaustion rather than wrapping onto earlier ticks.
#[test]
fn ticks_run_out() {
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(31);
    let end = at(1 << 32, 0);
    let (mut generator, start) = started(
        &codec,
        server_id,
        end - Duration::from_millis(1500),
        &mut random,
    );
    assert_eq!(start, end - Duration::from_secs(1));
    assert_eq!(
        generator.remaining(start),
        Remaining::Time(Duration::from_secs(1))
    );
    generator.nonces =
        NonceSequence::timed(random_key(&mut random), 2, (1 << 32) - 1, TICK_BITS, start);
    for _ in 0..4 {
        generator.issue(&[], start, &mut random).unwrap();
    }
    assert_eq!(
        generator.issue(&[], end, &mut random),
        Err(IssueError::Exhausted)
    );
    assert_eq!(
        generator.issue(&[], end, &mut random),
        Err(IssueError::Exhausted)
    );
    assert_eq!(
        generator.remaining(end + Duration::from_secs(9)),
        Remaining::Time(Duration::ZERO)
    );
    // A generator started after the end issues nothing.
    let mut late = ConnectionIdGenerator::new(codec.clone(), server_id, end, &mut random).unwrap();
    assert_eq!(
        late.issue(&[], end + Duration::from_secs(1), &mut random),
        Err(IssueError::Exhausted)
    );
}

/// One ciphertext-only statistic against the four-pass scheme, which a tick in clear within the plaintext would raise and the mask does not. It checks only this statistic, not that the mask is strong: a linear mask passes it too, so [`the_mask_is_splitmix64`] and [`time_prefixed_nonces_keep_their_layout`] pin the mask itself.
///
/// When every plaintext of a tick shares its left half, a collision in the second pass's left half, about one pair in `2^h` for halves of `h` bits, carries the plaintexts' right-half difference into the ciphertexts' right halves; tick bits there make that difference known to whoever knows when each identifier was issued. On a 1 + 4 byte configuration (h = 20) with a 16-bit tick, whose top eleven bits fill the left half with the server identifier and reserved bit and whose low five start the right half, 32 ticks of 2^15 identifiers give a χ² over 31 degrees of freedom that rises by about 36 a server identifier with the tick in clear. Summed over 8 server identifiers it should stay near 248 ± 22 for the masked tick and for nonces without a tick.
///
/// Every tick issues all 2^15 counts, so the plaintexts of a tick are the same whatever the permutation key, and the clear and masked statistics depend only on the codec key, fixed here: they are one sample under one key, 534 and 252, rather than a test over keys. Only nonces without a tick vary with the random source.
#[test]
fn the_masked_tick_passes_the_left_half_collision_statistic() {
    const SERVERS: u8 = 8;
    const TICK: u64 = 0x5a5 << 5;
    let codec = codec(1, 4, 0, KEY);
    let mut random = Sequence(0x5eed);
    let statistic = |random: &mut Sequence,
                     nonce: &mut dyn FnMut(
        &mut ConnectionIdGenerator,
        u64,
        &mut Sequence,
    ) -> ConnectionId| {
        let mut total = 0.0;
        for server in 0..SERVERS {
            // Built directly, as `new` refuses nonces this short without a tick, drawing the key it would.
            let mut generator = ConnectionIdGenerator {
                codec: codec.clone(),
                server_id: ServerId::new(&[server]).unwrap(),
                nonces: NonceSequence::new(random_key(random), 31),
                prepared: Prepared::NONE,
            };
            let mut buckets = [0f64; 32];
            for tick in 0..32 {
                for _ in 0..1 << 15 {
                    let identifier = nonce(&mut generator, tick, random);
                    let block = identifier[1..6]
                        .iter()
                        .fold(0u64, |block, byte| block << 8 | u64::from(*byte));
                    buckets[((block >> 15 & 31) ^ tick) as usize] += 1.0;
                }
            }
            let expected = f64::from(1u32 << 15);
            total += buckets
                .iter()
                .map(|observed| (observed - expected).powi(2) / expected)
                .sum::<f64>();
        }
        total
    };
    // The tick in clear: [reserved][tick][count], built here to show the statistic detects it.
    let clear = statistic(&mut random, &mut |generator, tick, _| {
        let count = generator.nonces.next;
        generator.nonces.next = (count + 1) % (1 << 15);
        let head = ((TICK | tick) << 15 | count) as u32;
        generator
            .codec
            .encode(&generator.server_id, &head.to_be_bytes(), 0, &[])
            .unwrap()
    });
    let masked = statistic(&mut random, &mut |generator, tick, random| {
        if tick == 0 && generator.nonces.ticks.is_none() {
            generator.nonces = NonceSequence::timed(random_key(random), 15, TICK, 16, at(TICK, 0));
        }
        generator.issue(&[], at(TICK | tick, 0), random).unwrap()
    });
    let without_tick = statistic(&mut random, &mut |generator, _, random| {
        generator.issue(&[], EPOCH, random).unwrap()
    });
    assert!(
        clear > 336.0,
        "the tick in clear is distinguishable: {clear}"
    );
    assert!(masked < 336.0, "the masked tick: {masked}");
    assert!(
        without_tick < 336.0,
        "nonces without a tick: {without_tick}"
    );
}

#[test]
fn random_and_unroutable_identifiers() {
    let mut random = Sequence(5);
    assert_eq!(
        ConnectionId::random(0, &mut random),
        Some(ConnectionId::EMPTY)
    );
    assert_eq!(ConnectionId::random(21, &mut random), None);
    let first = ConnectionId::random(20, &mut random).unwrap();
    assert_eq!(first.len(), 20);
    assert_ne!(first, ConnectionId::random(20, &mut random).unwrap());

    assert_eq!(ConnectionId::unroutable(0, &mut random), None);
    assert_eq!(ConnectionId::unroutable(21, &mut random), None);
    let codecs = ConnectionIdCodecs::new();
    for size in 1..=20 {
        let identifier = ConnectionId::unroutable(size, &mut random).unwrap();
        assert_eq!(identifier.len(), size);
        assert!(is_unroutable(identifier[0]));
        assert_eq!(codecs.connection_id_size(&identifier), Some(size));
        assert_eq!(codecs.server_id(&identifier), None);
    }
}

/// Two instances issuing under the same server identifier and key, such as a process and its restart, share nothing but their random permutation keys, so their nonces coincide only as two independent random permutations of the space do: `n₁ n₂ / 2^bits` in expectation. This checks that rate on a small space, the only protection between instances whose nonces have no tick.
#[test]
fn instances_collide_at_the_random_permutation_rate() {
    const BITS: u32 = 12;
    const ISSUED: u64 = 64;
    const TRIALS: u32 = 400;
    let codec = codec(3, 6, 0, ServerIdProtection::ClearText);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(0xdead_beef_cafe_f00d);
    let mut collisions = 0u32;
    for _ in 0..TRIALS {
        let issue = |random: &mut Sequence| {
            let mut generator =
                ConnectionIdGenerator::new(codec.clone(), server_id, EPOCH, random).unwrap();
            // The count is cut, and the key is the one the generator drew.
            generator.nonces.bits = BITS;
            (0..ISSUED)
                .map(|_| {
                    let identifier = generator.issue(&[], EPOCH, random).unwrap();
                    codec.decode(&identifier).unwrap().nonce().to_vec()
                })
                .collect::<BTreeSet<Vec<u8>>>()
        };
        let first = issue(&mut random);
        let second = issue(&mut random);
        collisions += first.intersection(&second).count() as u32;
    }
    // The expectation is 64 × 64 / 4096 = 1 a trial; over 400 trials the mean's standard deviation is 0.05.
    let mean = f64::from(collisions) / f64::from(TRIALS);
    assert!(
        (0.75..1.25).contains(&mean),
        "mean collisions a trial {mean}"
    );
}

/// A clock stepped back hours, as after a virtual machine is restored, does not stop a generator issuing: it keeps issuing on its tick, renewing to the tick after the last as counts run out, so that its own nonces never repeat, and reports how far behind the clock read. Once the clock passes its tick, nothing more is reported.
#[test]
fn a_clock_stepped_back_hours_keeps_issuing() {
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(31);
    let (mut generator, start) = started(&codec, server_id, at(20_000, 500), &mut random);
    assert_eq!(start, at(20_001, 0));
    // Few counts a tick, so that the step spans renewals.
    generator.nonces.bits = 4;
    let mut seen = BTreeSet::new();
    let mut issue = |generator: &mut ConnectionIdGenerator, time, random: &mut Sequence| {
        let identifier = generator.issue(&[], time, random)?;
        let nonce = codec.decode(&identifier).unwrap().nonce().to_vec();
        assert!(seen.insert(nonce.clone()), "a nonce repeats");
        Ok::<u64, IssueError>(tick_of(&nonce, TICK_BITS))
    };
    for _ in 0..8 {
        assert_eq!(
            issue(&mut generator, at(20_001, 200), &mut random),
            Ok(20_001)
        );
    }
    // A tick already issued on is issued on whatever the clock reads, and a reading up to a second before its start is not reported.
    for time in [at(20_000, 600), at(20_000, 0)] {
        assert_eq!(issue(&mut generator, time, &mut random), Ok(20_001));
    }
    assert_eq!(generator.clock_behind(), ClockBehind::default());
    // Three hours back: 200 identifiers on ticks 20,001 to 20,013, none repeated.
    let stepped = at(20_001 - 3 * 3600, 200);
    let ticks: Vec<u64> = (0..197)
        .map(|_| issue(&mut generator, stepped, &mut random).unwrap())
        .collect();
    assert!(ticks.is_sorted());
    assert_eq!((ticks[0], ticks[196]), (20_001, 20_013));
    let largest = at(20_013, 0) - stepped;
    assert_eq!(
        generator.clock_behind(),
        ClockBehind {
            count: 197,
            largest
        }
    );
    // The largest step is kept when a smaller one follows.
    assert_eq!(
        issue(&mut generator, at(20_013 - 3600, 0), &mut random),
        Ok(20_013)
    );
    assert_eq!(
        generator.clock_behind(),
        ClockBehind {
            count: 198,
            largest
        }
    );
    // Once the clock is past the tick again, identifiers are issued as before, and none is reported.
    assert_eq!(
        issue(&mut generator, at(20_014, 100), &mut random),
        Ok(20_014)
    );
    assert_eq!(generator.clock_behind().count, 198);
}

/// A tick not yet issued on is waited for while it starts at most a second after the latest reading the generator trusts: a reading up to a second older than the one the tick was chosen from arrived late, as one a worker took before the generator's lock, while an older one means the clock stepped back, and is issued on.
#[test]
fn a_late_reading_waits_and_a_step_back_issues() {
    let codec = codec(3, 8, 0, KEY);
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let mut random = Sequence(41);
    let tick =
        |identifier: ConnectionId| tick_of(codec.decode(&identifier).unwrap().nonce(), TICK_BITS);
    // Made at 100.3 s, on tick 101: a reading of 99.9 s arrived late, and a successor made at 100.5 s would take tick 101 too.
    let (mut generator, start) = started(&codec, server_id, at(100, 300), &mut random);
    assert_eq!(start, at(101, 0));
    for late in [at(99, 900), at(99, 300)] {
        assert_eq!(
            generator.issue(&[], late, &mut random),
            Err(IssueError::NotBefore(start)),
            "{late:?}"
        );
    }
    assert_eq!(generator.clock_behind(), ClockBehind::default());
    // More than a second older is a step back, issued on ahead of the clock.
    let stepped = at(99, 299);
    assert_eq!(
        tick(generator.issue(&[], stepped, &mut random).unwrap()),
        101
    );
    assert_eq!(
        generator.clock_behind(),
        ClockBehind {
            count: 1,
            largest: start - stepped
        }
    );
    // A tick renewed within its second is waited for from the reading it was renewed at: one 0.95 s older arrived late, even though it is 1.05 s before the tick.
    let (mut generator, start) = started(&codec, server_id, at(40, 0), &mut random);
    generator.nonces = NonceSequence::timed(random_key(&mut random), 0, 41, TICK_BITS, at(40, 0));
    assert_eq!(tick(generator.issue(&[], start, &mut random).unwrap()), 41);
    let renewed = at(42, 0);
    assert_eq!(
        generator.issue(&[], at(41, 900), &mut random),
        Err(IssueError::NotBefore(renewed))
    );
    assert_eq!(
        generator.issue(&[], at(40, 950), &mut random),
        Err(IssueError::NotBefore(renewed))
    );
    assert_eq!(generator.clock_behind(), ClockBehind::default());
    // One more than a second older than the renewal reading is a step back, though less than a second before the old tick's start.
    assert_eq!(
        tick(generator.issue(&[], at(40, 850), &mut random).unwrap()),
        42
    );
    assert_eq!(
        generator.clock_behind(),
        ClockBehind {
            count: 1,
            largest: Duration::from_millis(1150)
        }
    );
    // A late reading that itself renews the tick still waits: the old tick's start, 41 s, is a reading the generator has had.
    let (mut generator, _) = started(&codec, server_id, at(40, 0), &mut random);
    generator.nonces = NonceSequence::timed(random_key(&mut random), 0, 41, TICK_BITS, at(40, 0));
    assert_eq!(
        tick(generator.issue(&[], at(41, 50), &mut random).unwrap()),
        41
    );
    assert_eq!(
        generator.issue(&[], at(40, 700), &mut random),
        Err(IssueError::NotBefore(at(42, 0)))
    );
    assert_eq!(generator.clock_behind(), ClockBehind::default());
    // A tick renewed on a reading more than a second before the old tick's start is renewed behind the clock, and issued on 2.1 s ahead of it: only a tick within a second waits.
    let (mut generator, start) = started(&codec, server_id, at(40, 0), &mut random);
    generator.nonces = NonceSequence::timed(random_key(&mut random), 0, 41, TICK_BITS, at(40, 0));
    assert_eq!(tick(generator.issue(&[], start, &mut random).unwrap()), 41);
    assert_eq!(
        tick(generator.issue(&[], at(39, 900), &mut random).unwrap()),
        42
    );
    assert_eq!(
        generator.clock_behind(),
        ClockBehind {
            count: 1,
            largest: Duration::from_millis(2100)
        }
    );
}
