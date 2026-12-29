// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! The packets a connection has received in one packet number space: which to drop as duplicates ([RFC 9000 §12.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.3)), and when and how to acknowledge them ([§13.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2)).
//!
//! A connection keeps one [`ReceivedPackets`] for each space. Once a packet opens, it drops the packet if [`is_duplicate`](ReceivedPackets::is_duplicate), and otherwise processes its frames and records it with [`insert`](ReceivedPackets::insert). It sends an ACK frame by [`ack_deadline`](ReceivedPackets::ack_deadline), and may add one to a packet it sends sooner. It writes the frame with [`encode_ack`](ReceivedPackets::encode_ack), and once the packet carrying it is sent, calls [`on_ack_sent`](ReceivedPackets::on_ack_sent) before it records another packet, so that a frame written into a packet that is then abandoned leaves the acknowledgment due.
//!
//! # Bounds
//!
//! The packet numbers received are kept as at most [`RANGE_COUNT_LIMIT`] ranges, in place, so that a peer that leaves gaps costs a bounded amount of memory and nothing is allocated. When a gap would need one more, the lowest range is forgotten and a floor rises above it: every packet number below the floor counts as a duplicate, since the connection can no longer be certain it did not process it, which is how §12.3 and §13.2.3 suggest bounding the state. A packet that arrives that late is dropped, and its sender retransmits what it carried. The largest packet number received is never forgotten, since packet numbers are recovered from it ([§17.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.1)).

use crate::frame::{ACK_RANGE_COUNT_LIMIT, AckEncoding, AckFrame};
use crate::wire::{PacketNumber, VarInt};
use core::fmt;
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
#[derive(Clone)]
pub struct ReceivedPackets {
    /// The ranges received, the lowest first, neither overlapping nor adjacent: `ranges[..length]` holds them.
    ranges: [Range; RANGE_COUNT_LIMIT],
    /// The count of ranges in use.
    length: usize,
    /// Every packet number below this counts as received, the ranges below it having been forgotten; every range starts at or above it.
    floor: u64,
    /// The largest packet number received, and when.
    largest: Option<(PacketNumber, Duration)>,
    /// The largest ack-eliciting packet number received.
    largest_ack_eliciting: Option<u64>,
    /// The lowest packet number recorded since the last ACK frame was sent, if one was.
    unacknowledged: Option<u64>,
    /// When the earliest ack-eliciting packet recorded since the last ACK frame was sent was received.
    ack_eliciting_since: Option<Duration>,
    /// Whether an ACK frame is due when that packet was received, rather than the delay after.
    immediate: bool,
}

impl fmt::Debug for ReceivedPackets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReceivedPackets")
            .field("ranges", &&self.ranges[..self.length])
            .field("floor", &self.floor)
            .field("largest", &self.largest)
            .field("largest_ack_eliciting", &self.largest_ack_eliciting)
            .field("unacknowledged", &self.unacknowledged)
            .field("ack_eliciting_since", &self.ack_eliciting_since)
            .field("immediate", &self.immediate)
            .finish()
    }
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
            unacknowledged: None,
            ack_eliciting_since: None,
            immediate: false,
        }
    }

    /// The largest packet number received, which recovers the packet numbers of later packets, or `None` if none was.
    #[inline]
    pub fn largest(&self) -> Option<PacketNumber> {
        self.largest.map(|(packet_number, _)| packet_number)
    }

    /// Whether a packet with `packet_number` was received before, being in a range, or may have been, being below the floor of forgotten ranges. A connection drops such a packet once it has opened it, never before ([RFC 9001 §9.5](https://www.rfc-editor.org/rfc/rfc9001.html#section-9.5)).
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

    /// Records the packet with `packet_number`, which [`is_duplicate`](Self::is_duplicate) found is not a duplicate and which was processed, received at `time` on the caller's monotonic clock; `ack_eliciting` if it carried a frame other than ACK, PADDING and CONNECTION_CLOSE. A packet held until its keys arrived is recorded with the time it was received, so that the delay its acknowledgment reports includes the wait ([RFC 9000 §13.2.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.5)).
    #[inline]
    pub fn insert(&mut self, packet_number: PacketNumber, ack_eliciting: bool, time: Duration) {
        let value = packet_number.value();
        // Most packets arrive in order, extending the top range. Such a packet is above every other: the largest, the largest ack-eliciting one if it is one, waiting only if none waits below it, and never reordered, though it may follow a gap.
        if let Some(top) = self.ranges[..self.length].last_mut()
            && value == top.end + 1
        {
            top.end = value;
            let start = top.start;
            self.largest = Some((packet_number, time));
            self.unacknowledged.get_or_insert(value);
            if ack_eliciting {
                let gap = self
                    .largest_ack_eliciting
                    .map_or(start > 0, |largest| start > largest + 1);
                self.largest_ack_eliciting = Some(value);
                self.wait(gap, time);
            }
            return;
        }
        self.insert_any(packet_number, ack_eliciting, time);
    }

    /// Records any packet, as [`insert`](Self::insert) does.
    #[inline(never)]
    fn insert_any(&mut self, packet_number: PacketNumber, ack_eliciting: bool, time: Duration) {
        let value = packet_number.value();
        if self
            .largest
            .is_none_or(|(largest, _)| packet_number > largest)
        {
            self.largest = Some((packet_number, time));
        }
        let start = self.add(value);
        self.unacknowledged = Some(
            self.unacknowledged
                .map_or(value, |lowest| lowest.min(value)),
        );
        if !ack_eliciting {
            return;
        }
        // Acknowledge at once a packet that arrives out of order, or after a gap, so that its sender detects losses sooner (§13.2.1). Packets are missing between the largest ack-eliciting one and this one when the range that holds this one starts above the packet after that one. That is exact while that packet is kept, or is the highest forgotten; packets forgotten above it count as missing, which only acknowledges sooner, as does a packet in no range, below the floor or forgotten at once. The first ack-eliciting packet of a space counts as following one numbered −1, since every space starts at 0, so that it too is acknowledged at once after a gap.
        let reordered = match self.largest_ack_eliciting {
            Some(largest) if value < largest => true,
            Some(largest) => start.is_none_or(|start| start > largest + 1),
            None => start.is_none_or(|start| start > 0),
        };
        self.largest_ack_eliciting =
            Some(self.largest_ack_eliciting.map_or(value, |l| l.max(value)));
        self.wait(reordered, time);
    }

    /// Takes an ack-eliciting packet received at `time`, which calls for an acknowledgment at once if `immediate`, as the second waiting does in any case (§13.2.2).
    #[inline]
    fn wait(&mut self, immediate: bool, time: Duration) {
        if immediate || self.ack_eliciting_since.is_some() {
            self.immediate = true;
        }
        self.ack_eliciting_since = Some(
            self.ack_eliciting_since
                .map_or(time, |since| since.min(time)),
        );
    }

    /// When an ACK frame is due ([RFC 9000 §13.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.1)): `max_ack_delay`, the endpoint's own transport parameter, after the earliest ack-eliciting packet received since the last ACK frame was sent, or when that packet was received if another calls for it sooner; `None` if no ack-eliciting packet waits. Initial and Handshake packets are acknowledged at once, with a `max_ack_delay` of zero. A packet held until its keys arrived is recorded with the time it was received, so its deadline may already have passed when they do.
    #[inline]
    pub fn ack_deadline(&self, max_ack_delay: Duration) -> Option<Duration> {
        let since = self.ack_eliciting_since?;
        Some(if self.immediate {
            since
        } else {
            since.saturating_add(max_ack_delay)
        })
    }

    /// Whether a packet was recorded since the last ACK frame was sent, ack-eliciting or not, so that a connection sending a packet in this space anyway may add an ACK frame to it (§13.2). It is never a reason to send a packet: an endpoint must not send a packet that is not ack-eliciting in response to one that is not ([§13.2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.1)), and only [`ack_deadline`](Self::ack_deadline) makes an ACK frame due.
    #[inline]
    pub fn has_unacknowledged(&self) -> bool {
        self.unacknowledged.is_some()
    }

    /// Writes, at the start of `output`, an ACK frame for the packets received, the largest ranges first, as many as fit, with the delay from when the largest was received until `time`, scaled down by `ack_delay_exponent`, the endpoint's own transport parameter.
    ///
    /// Returns the frame's size and the count of ranges written, or `None` if no packet was received or not even the first range fits.
    pub fn encode_ack(
        &self,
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
        AckFrame::encode(output, delay, ranges, None)
    }

    /// Takes the sending of a packet carrying the ACK frame that [`encode_ack`](Self::encode_ack) wrote as `encoding`. No acknowledgment is then due until another packet is recorded, unless the frame left out a range holding a packet recorded since the last ACK frame was sent, which another frame must then acknowledge.
    ///
    /// The connection calls this once the packet is committed to be sent, before it records another packet in this space: the frame's ranges are read from those kept, so a packet recorded in between could make it seem to list one it did not.
    pub fn on_ack_sent(&mut self, encoding: AckEncoding) {
        let Some(lowest) = self.unacknowledged else {
            return;
        };
        // The frame lists the highest ranges; it acknowledges every packet waiting if it lists them all, or reaches down to the lowest packet waiting. A packet below every range was forgotten, and no frame can acknowledge it.
        let index = self.length.saturating_sub(encoding.range_count);
        let acknowledged = index == 0
            || self.ranges[..self.length]
                .get(index)
                .is_some_and(|range| range.start <= lowest);
        if acknowledged {
            self.unacknowledged = None;
            self.ack_eliciting_since = None;
            self.immediate = false;
        }
    }

    /// Clears the acknowledgment due, as sending a frame that lists every range does. The connection calls this instead of [`on_ack_sent`](Self::on_ack_sent) for a frame that had the most room any frame in this space can have, so that another would only repeat it; the sender of a packet it left out retransmits what that packet carried.
    pub fn clear_due(&mut self) {
        self.unacknowledged = None;
        self.ack_eliciting_since = None;
        self.immediate = false;
    }

    /// The index of the lowest range whose end reaches `packet_number` or the number before it, `length` if none does.
    #[inline]
    fn position(&self, packet_number: u64) -> usize {
        self.ranges[..self.length].partition_point(|range| range.end + 1 < packet_number)
    }

    /// Adds `packet_number` to the ranges, returning the start of the range that holds it, or `None` if it is below the floor or was forgotten at once, being lower than every range when they are full.
    #[inline]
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
