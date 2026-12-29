// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The packets a connection has received in one packet number space: which to drop as duplicates ([RFC 9000 §12.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.3)), and when and how to acknowledge them ([§13.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2)).
//!
//! A connection keeps one [`ReceivedPackets`] for each space. Once a packet opens, it drops the packet if [`is_duplicate`](ReceivedPackets::is_duplicate), and otherwise processes its frames and records it with [`insert`](ReceivedPackets::insert). It sends an ACK frame by [`ack_deadline`](ReceivedPackets::ack_deadline), and may add one to any packet it sends sooner, written by [`encode_ack`](ReceivedPackets::encode_ack).
//!
//! # Bounds
//!
//! The packet numbers received are kept as at most [`RANGE_COUNT_LIMIT`] ranges, in place, so that a peer that leaves gaps costs a bounded amount of memory and nothing is allocated. When a gap would need one more, the lowest range is forgotten and a floor rises above it: every packet number below the floor counts as a duplicate, since the connection can no longer be certain it did not process it, which is how §12.3 and §13.2.3 suggest bounding the state. A packet that arrives that late is dropped, and its sender retransmits what it carried. The largest packet number received is never forgotten, since packet numbers are recovered from it ([§17.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.1)).

use crate::frame::{ACK_RANGE_COUNT_LIMIT, AckEncoding, AckFrame};
use crate::wire::{PacketNumber, VarInt};
use core::time::Duration;

#[cfg(test)]
mod tests;

/// The most ranges of packet numbers a [`ReceivedPackets`] keeps, as many as an ACK frame written by [`AckFrame::encode`] carries.
pub const RANGE_COUNT_LIMIT: usize = ACK_RANGE_COUNT_LIMIT;

/// A range of packet numbers received, from `start` to `end` inclusive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Range {
    start: u64,
    end: u64,
}

/// The packets received in one packet number space.
#[derive(Clone, Debug)]
pub struct ReceivedPackets {
    /// The ranges received, the lowest first, neither overlapping nor adjacent: `ranges[..length]` holds them.
    ranges: [Range; RANGE_COUNT_LIMIT],
    length: usize,
    /// Every packet number below this counts as received, the ranges below it having been forgotten; every range starts above it.
    floor: u64,
    /// The largest packet number received, and when.
    largest: Option<(PacketNumber, Duration)>,
    /// The largest ack-eliciting packet number received.
    largest_ack_eliciting: Option<u64>,
    /// Whether a packet was received since the last ACK frame was written.
    unacknowledged: bool,
    /// When the first ack-eliciting packet since the last ACK frame was written was received, and whether an ACK frame is due then rather than after the delay.
    ack_eliciting_since: Option<Duration>,
    immediate: bool,
}

impl Default for ReceivedPackets {
    fn default() -> Self {
        Self::new()
    }
}

impl ReceivedPackets {
    /// No packets received.
    pub const fn new() -> Self {
        Self {
            ranges: [Range { start: 0, end: 0 }; RANGE_COUNT_LIMIT],
            length: 0,
            floor: 0,
            largest: None,
            largest_ack_eliciting: None,
            unacknowledged: false,
            ack_eliciting_since: None,
            immediate: false,
        }
    }

    /// The largest packet number received, which recovers the packet numbers of later packets, or `None` if none was.
    #[inline]
    pub fn largest(&self) -> Option<PacketNumber> {
        self.largest.map(|(packet_number, _)| packet_number)
    }

    /// Whether a packet with `packet_number` was received before, or may have been: whether it is below the floor of forgotten ranges. A connection drops such a packet once it has opened it, never before ([RFC 9001 §9.5](https://www.rfc-editor.org/rfc/rfc9001.html#section-9.5)).
    #[inline]
    pub fn is_duplicate(&self, packet_number: PacketNumber) -> bool {
        let packet_number = packet_number.value();
        if packet_number < self.floor {
            return true;
        }
        // Most packets arrive in order, above every range.
        match self.ranges[..self.length].last() {
            Some(top) if packet_number > top.end => false,
            Some(_) => {
                // The lowest range ending at or above it, which the top one does.
                let index =
                    self.ranges[..self.length].partition_point(|range| range.end < packet_number);
                self.ranges[index].start <= packet_number
            }
            None => false,
        }
    }

    /// Records the packet with `packet_number`, which is not a duplicate and was processed, received at `time` on the caller's monotonic clock; `ack_eliciting` if it carried a frame other than ACK, PADDING and CONNECTION_CLOSE. A packet held until its keys arrived is recorded with the time it was received, so that the delay its acknowledgment reports includes the wait ([RFC 9000 §13.2.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.5)). Recording a duplicate changes only when an acknowledgment is due.
    #[inline]
    pub fn insert(&mut self, packet_number: PacketNumber, ack_eliciting: bool, time: Duration) {
        let value = packet_number.value();
        let start = match self.ranges[..self.length].last_mut() {
            // Most packets arrive in order, extending the top range, which ends at the largest.
            Some(top) if value == top.end + 1 => {
                top.end = value;
                self.largest = Some((packet_number, time));
                Some(top.start)
            }
            _ => {
                if self
                    .largest
                    .is_none_or(|(largest, _)| packet_number > largest)
                {
                    self.largest = Some((packet_number, time));
                }
                self.add(value)
            }
        };
        self.unacknowledged = true;
        if !ack_eliciting {
            return;
        }
        // Acknowledge at once a packet that arrives out of order, or after a gap, so that its sender detects losses sooner (§13.2.1); and the second ack-eliciting packet in any case (§13.2.2). Packets are missing between the largest ack-eliciting one and this one exactly when the range that holds this one does not hold that one too.
        let reordered = match self.largest_ack_eliciting {
            Some(largest) if value < largest => true,
            Some(largest) => start.is_none_or(|start| start > largest),
            None => start.is_none_or(|start| start > 0),
        };
        self.largest_ack_eliciting =
            Some(self.largest_ack_eliciting.map_or(value, |l| l.max(value)));
        if reordered || self.ack_eliciting_since.is_some() {
            self.immediate = true;
        }
        self.ack_eliciting_since.get_or_insert(time);
    }

    /// When an ACK frame is due ([RFC 9000 §13.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.1)): `max_ack_delay` after the first ack-eliciting packet received since the last one was written, or when that packet was received if a later or reordered one calls for it sooner; `None` if no ack-eliciting packet waits. Initial and Handshake packets are acknowledged at once, with a `max_ack_delay` of zero; before the handshake is confirmed, a connection may wait no longer than its own `max_ack_delay` transport parameter after that.
    #[inline]
    pub fn ack_deadline(&self, max_ack_delay: Duration) -> Option<Duration> {
        let since = self.ack_eliciting_since?;
        Some(if self.immediate {
            since
        } else {
            since.saturating_add(max_ack_delay)
        })
    }

    /// Whether a packet was received since the last ACK frame was written, ack-eliciting or not: a connection sending another packet in this space may add an ACK frame to it (§13.2).
    #[inline]
    pub fn has_unacknowledged(&self) -> bool {
        self.unacknowledged
    }

    /// Writes an ACK frame for the packets received at the start of `output`, the largest ranges first, as many as fit, with the delay since the largest was received at `time` scaled down by `ack_delay_exponent`, the endpoint's own transport parameter. It then counts every packet received so far as acknowledged, until the next arrives.
    ///
    /// Returns the frame's size and the count of ranges written, or `None`, changing nothing, if no packet was received or not even the first range fits.
    pub fn encode_ack(
        &mut self,
        output: &mut [u8],
        time: Duration,
        ack_delay_exponent: u8,
    ) -> Option<AckEncoding> {
        let (_, received) = self.largest?;
        let elapsed = time.saturating_sub(received);
        let microseconds = elapsed
            .as_secs()
            .saturating_mul(1_000_000)
            .saturating_add(u64::from(elapsed.subsec_micros()));
        let delay = microseconds
            .checked_shr(u32::from(ack_delay_exponent))
            .unwrap_or(0)
            .min(VarInt::MAX.value());
        let ranges = self.ranges[..self.length]
            .iter()
            .rev()
            .map(|range| range.start..=range.end);
        let encoding = AckFrame::encode(output, delay, ranges, None)?;
        self.unacknowledged = false;
        self.ack_eliciting_since = None;
        self.immediate = false;
        Some(encoding)
    }

    /// The index of the lowest range whose end reaches `packet_number` or the number before it, `length` if none does.
    #[inline]
    fn position(&self, packet_number: u64) -> usize {
        self.ranges[..self.length]
            .partition_point(|range| range.end.saturating_add(1) < packet_number)
    }

    /// Adds `packet_number` to the ranges, returning the start of the range that holds it, or `None` if it is below the floor or was forgotten at once, being lower than every range when they are full.
    #[inline(never)]
    fn add(&mut self, packet_number: u64) -> Option<u64> {
        if packet_number < self.floor {
            return None;
        }
        let index = match self.ranges[..self.length].last() {
            Some(top) if packet_number > top.end + 1 => self.length,
            Some(_) => self.position(packet_number),
            None => 0,
        };
        if let Some(range) = self.ranges[..self.length].get_mut(index) {
            // The range ends no lower than just below the packet number, and the one below it ends lower still.
            if range.end + 1 != packet_number {
                if range.start <= packet_number {
                    return Some(range.start);
                }
                if range.start == packet_number + 1 {
                    range.start = packet_number;
                    return Some(packet_number);
                }
            } else {
                // The range ends just below: extend it, joining the one above if that starts just after.
                range.end = packet_number;
                let start = range.start;
                if let Some(&above) = self.ranges[..self.length].get(index + 1)
                    && above.start == packet_number + 1
                {
                    self.ranges[index].end = above.end;
                    self.ranges.copy_within(index + 2..self.length, index + 1);
                    self.length -= 1;
                }
                return Some(start);
            }
        }
        let mut index = index;
        if self.length == RANGE_COUNT_LIMIT {
            if index == 0 {
                // Lower than every range kept: forgotten at once.
                self.floor = packet_number + 1;
                return None;
            }
            self.floor = self.ranges[0].end + 1;
            self.ranges.copy_within(1..self.length, 0);
            self.length -= 1;
            index -= 1;
        }
        self.ranges.copy_within(index..self.length, index + 1);
        self.ranges[index] = Range {
            start: packet_number,
            end: packet_number,
        };
        self.length += 1;
        Some(packet_number)
    }
}
