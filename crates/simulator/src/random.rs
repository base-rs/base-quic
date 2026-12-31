// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The simulation's seeded choices.

use base_quic::wire::RandomSource;
use std::time::Duration;

/// The parts per million that [`Random::chance`] takes: one in a million is 1, and always is `MILLION`.
pub const MILLION: u32 = 1_000_000;

/// A seeded source of the simulation's choices: SplitMix64, whose every seed gives its own sequence. It is not unpredictable, so it stands in for the random sources of base-quic's endpoints only in simulations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Random {
    state: u64,
}

impl Random {
    /// The sequence of `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// Whether an event that happens `per_million` times in a million happens this time. It always draws, so that the draws that follow are the same whatever the probability.
    pub fn chance(&mut self, per_million: u32) -> bool {
        self.next_u64() % u64::from(MILLION) < u64::from(per_million)
    }

    /// A duration from zero to `limit`, inclusive, to the nanosecond. It always draws.
    pub fn up_to(&mut self, limit: Duration) -> Duration {
        let draw = self.next_u64();
        let nanos = u64::try_from(limit.as_nanos()).unwrap_or(u64::MAX);
        Duration::from_nanos(draw % nanos.saturating_add(1))
    }

    /// A sequence of its own, seeded from this one's next draw.
    pub fn fork(&mut self) -> Self {
        Self::new(self.next_u64())
    }
}

impl RandomSource for Random {
    fn fill(&mut self, output: &mut [u8]) {
        for chunk in output.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes()[..chunk.len()]);
        }
    }
}

#[cfg(test)]
mod tests;
