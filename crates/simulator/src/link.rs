// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! How a link carries datagrams one way.

use crate::random::Random;
use std::num::NonZeroU64;
use std::time::Duration;

/// How a link carries datagrams one way: a bottleneck that queues them, then the wire, which loses, delays, reorders and duplicates them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkConfiguration {
    /// The one-way delay of every datagram.
    pub delay: Duration,
    /// The most a datagram's delay grows by, uniformly from zero; datagrams closer together than it may overtake one another.
    pub jitter: Duration,
    /// The datagrams lost on the wire, in a million.
    pub loss_per_million: u32,
    /// The datagrams delivered twice, in a million, the copy with a jitter of its own.
    pub duplication_per_million: u32,
    /// The datagrams held back by [`reordering_delay`](Self::reordering_delay), in a million, so that those after them overtake them.
    pub reordering_per_million: u32,
    /// How long a reordered datagram is held back.
    pub reordering_delay: Duration,
    /// The bottleneck's rate, in bytes a second, or `None` for none: a datagram waits for those before it to be sent, and takes its size over the rate to send.
    pub rate: Option<NonZeroU64>,
    /// The most bytes the bottleneck holds, those waiting and those of the datagram it is sending that it has yet to send, which with the rate bounds its queueing delay; a datagram that would exceed it is dropped.
    pub queue_size_limit: usize,
}

impl LinkConfiguration {
    /// A link that delivers every datagram at once, in order, without a bottleneck.
    pub const IDEAL: Self = Self {
        delay: Duration::ZERO,
        jitter: Duration::ZERO,
        loss_per_million: 0,
        duplication_per_million: 0,
        reordering_per_million: 0,
        reordering_delay: Duration::ZERO,
        rate: None,
        queue_size_limit: usize::MAX,
    };

    /// An ideal link but for a one-way `delay`.
    pub const fn delayed(delay: Duration) -> Self {
        Self {
            delay,
            ..Self::IDEAL
        }
    }
}

/// What became of a datagram on a link.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Fate {
    /// It arrives at this time, and if duplicated, its copy at the second.
    Delivered(Duration, Option<Duration>),
    /// The wire lost it.
    Lost,
    /// The bottleneck's queue was full.
    Dropped,
}

/// A link's state: its configuration, its own random sequence, and when its bottleneck is next free.
#[derive(Clone, Debug)]
pub(crate) struct Link {
    pub(crate) configuration: LinkConfiguration,
    random: Random,
    free_at: Duration,
}

impl Link {
    pub(crate) fn new(configuration: LinkConfiguration, random: Random) -> Self {
        Self {
            configuration,
            random,
            free_at: Duration::ZERO,
        }
    }

    /// Carries a datagram of `size` bytes sent at `time`. Every datagram draws five numbers, whatever the configuration, so that the same datagram of a run meets the same chances under another.
    pub(crate) fn carry(&mut self, size: usize, time: Duration) -> Fate {
        let configuration = &self.configuration;
        let lost = self.random.chance(configuration.loss_per_million);
        let jitter = self.random.up_to(configuration.jitter);
        let reordered = self.random.chance(configuration.reordering_per_million);
        let duplicated = self.random.chance(configuration.duplication_per_million);
        let copy_jitter = self.random.up_to(configuration.jitter);
        let sent = match configuration.rate {
            None => time,
            Some(rate) => {
                let start = time.max(self.free_at);
                let waiting = transmission_size(start - time, rate);
                if waiting.saturating_add(size as u64) > configuration.queue_size_limit as u64 {
                    return Fate::Dropped;
                }
                self.free_at = start + transmission_time(size, rate);
                self.free_at
            }
        };
        if lost {
            return Fate::Lost;
        }
        let arrival = sent + configuration.delay;
        let held = if reordered {
            configuration.reordering_delay
        } else {
            Duration::ZERO
        };
        let copy = duplicated.then(|| arrival + copy_jitter);
        Fate::Delivered(arrival + jitter + held, copy)
    }
}

/// How long `size` bytes take to send at `rate` bytes a second, to the nanosecond, rounded up.
fn transmission_time(size: usize, rate: NonZeroU64) -> Duration {
    let nanos = (size as u128 * 1_000_000_000).div_ceil(u128::from(rate.get()));
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// How many bytes `time` sends at `rate` bytes a second, rounded down.
fn transmission_size(time: Duration, rate: NonZeroU64) -> u64 {
    let size = time.as_nanos().saturating_mul(u128::from(rate.get())) / 1_000_000_000;
    u64::try_from(size).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
