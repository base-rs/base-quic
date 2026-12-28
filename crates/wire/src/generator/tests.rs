// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::{ConnectionIdGenerator, IssueError, NonceSequence};
use crate::{
    Codepoint, ConnectionId, ConnectionIdCodec, ConnectionIdCodecs, RoutingConfiguration, ServerId,
    ServerIdProtection, is_unroutable, random::tests::Sequence,
};
use std::{collections::BTreeSet, format, vec::Vec};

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
        assert_eq!(sequence.remaining(), 16 - issued);
        let mut nonce = [0u8; 4];
        sequence.next(&mut nonce, &mut random).unwrap();
        assert!(seen.insert(nonce));
    }
    let mut nonce = [0xaau8; 4];
    assert_eq!(sequence.next(&mut nonce, &mut random), None);
    assert_eq!(nonce, [0xaa; 4], "nothing is written");
    assert_eq!(sequence.remaining(), 0);
}

#[test]
fn issues_distinct_routable_identifiers() {
    let mut random = Sequence(0x1234_5678_9abc_def0);
    for protection in [
        ServerIdProtection::Encrypted([0x42; 16]),
        ServerIdProtection::ClearText,
    ] {
        for (nonce_size, server_use_size) in [(4, 0), (8, 2), (12, 4)] {
            let codec = codec(3, nonce_size, server_use_size, protection);
            let server_id = ServerId::new(&[7, 8, 9]).unwrap();
            let mut generator =
                ConnectionIdGenerator::new(codec.clone(), server_id, &mut random).unwrap();
            assert_eq!(generator.server_id(), server_id);
            assert_eq!(generator.codec().plaintext_size(), 3 + nonce_size);
            let expected = 1u64 << (8 * nonce_size.min(8) - 1);
            assert_eq!(generator.remaining(), expected);
            let mut codecs = ConnectionIdCodecs::new();
            codecs.insert(codec.clone());
            let mut identifiers = BTreeSet::new();
            let mut first_octets = BTreeSet::new();
            let server_use = [0x5a; 4];
            for _ in 0..512 {
                let identifier = generator
                    .issue(&server_use[..server_use_size], &mut random)
                    .unwrap();
                assert_eq!(identifier.len(), codec.connection_id_size());
                assert_eq!(codecs.server_id(&identifier), Some(server_id));
                assert_eq!(
                    codecs.connection_id_size(&identifier),
                    Some(identifier.len())
                );
                let plaintext = codec.decode(&identifier).unwrap();
                assert_eq!(plaintext.nonce()[0] & 0x80, 0, "the high bit is a router's");
                assert!(identifiers.insert(plaintext.nonce().to_vec()));
                first_octets.insert(identifier[0]);
            }
            assert_eq!(generator.remaining(), expected - 512);
            assert_eq!(
                first_octets.len(),
                32,
                "the first octet's low bits are random"
            );
            assert!(format!("{generator:?}").contains("remaining"));
        }
    }
}

#[test]
fn issue_checks_sizes() {
    let mut random = Sequence(77);
    let codec = codec(2, 4, 1, ServerIdProtection::ClearText);
    assert!(
        ConnectionIdGenerator::new(codec.clone(), ServerId::new(&[1]).unwrap(), &mut random)
            .is_none()
    );
    let mut generator =
        ConnectionIdGenerator::new(codec, ServerId::new(&[1, 2]).unwrap(), &mut random).unwrap();
    assert_eq!(
        generator.issue(&[], &mut random),
        Err(IssueError::ServerUseSize)
    );
    generator.nonces.next = 1 << generator.nonces.bits;
    assert_eq!(
        generator.issue(&[0], &mut random),
        Err(IssueError::Exhausted)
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

/// Two instances issuing under the same server identifier and key, such as a process and its restart, share nothing but their random permutation keys, so their nonces coincide only as two independent random permutations of the space do: `n₁ n₂ / 2^bits` in expectation. This checks that rate on a small space, and that the bound is the only protection between instances.
#[test]
fn instances_collide_at_the_random_permutation_rate() {
    const BITS: u32 = 12;
    const ISSUED: u64 = 64;
    const TRIALS: u32 = 400;
    let mut random = Sequence(0xdead_beef_cafe_f00d);
    let mut collisions = 0u32;
    for _ in 0..TRIALS {
        let mut keys = [[0u8; 16]; 2];
        for key in &mut keys {
            crate::RandomSource::fill(&mut random, key);
        }
        let [first, second] = keys.map(|key| NonceSequence::new(key, BITS));
        let first: BTreeSet<u64> = (0..ISSUED).map(|count| first.permute(count)).collect();
        collisions += (0..ISSUED)
            .filter(|&count| first.contains(&second.permute(count)))
            .count() as u32;
    }
    // The expectation is 64 × 64 / 4096 = 1 a trial; over 400 trials the mean's standard deviation is 0.05.
    let mean = f64::from(collisions) / f64::from(TRIALS);
    assert!(
        (0.75..1.25).contains(&mean),
        "mean collisions a trial {mean}"
    );
}

#[test]
fn instances_differ_by_their_random_source_alone() {
    let codec = codec(3, 8, 0, ServerIdProtection::Encrypted([0x42; 16]));
    let server_id = ServerId::new(&[7, 8, 9]).unwrap();
    let issue = |seed: u64| -> Vec<ConnectionId> {
        let mut random = Sequence(seed);
        let mut generator =
            ConnectionIdGenerator::new(codec.clone(), server_id, &mut random).unwrap();
        (0..1000)
            .map(|_| generator.issue(&[], &mut random).unwrap())
            .collect()
    };
    let nonces = |identifiers: &[ConnectionId]| -> BTreeSet<Vec<u8>> {
        identifiers
            .iter()
            .map(|identifier| codec.decode(identifier).unwrap().nonce().to_vec())
            .collect()
    };
    // A restart drawing a new key from its source shares no nonce with the first instance at this size, as the bound predicts (10⁶ / 2⁶³).
    assert!(nonces(&issue(1)).is_disjoint(&nonces(&issue(2))));
    // An instance whose source repeats, such as a simulation reusing its seed, repeats every nonce: the source must be unpredictable and differ per instance.
    assert_eq!(issue(3), issue(3));
}
