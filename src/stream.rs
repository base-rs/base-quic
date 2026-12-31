// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Streams ([RFC 9000 §2](https://www.rfc-editor.org/rfc/rfc9000.html#section-2)): their identifiers, and the receiving halves of those the peer opens, within the windows this endpoint gives them ([§4](https://www.rfc-editor.org/rfc/rfc9000.html#section-4)).
//!
//! A stream's data is kept as windows of the datagrams that carried it, without a copy, except for pieces of at most [`COPIED_SIZE_LIMIT`] bytes, which are copied into the stream's own storage, since a window costs more to keep and to read than the copy. A window keeps its datagram's storage only as [`SharedBuffer::keep`] allows: while that storage's pool has a slot free, so that data waiting to be read never starves the reads that receive datagrams. The application takes the data with [`Connection::read`](crate::connection::Connection::read), moving the windows into its own list, again without a copy.
//!
//! Data that arrives before data sent ahead of it waits in pieces ordered by offset. Their count is bounded in proportion to the connection's window ([§21.7](https://www.rfc-editor.org/rfc/rfc9000.html#section-21.7)): a packet whose data would need more is dropped unacknowledged, so that the peer sends it again, by when the data before it may have arrived.

use crate::TransportErrorCode;
use crate::frame::StreamFrame;
use crate::transport_parameters::{Role, TransportParameters};
use base_buffer::{BufferList, SharedBuffer};
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

#[cfg(test)]
mod tests;

/// The most bytes of a STREAM frame copied into its stream's own storage, rather than kept as a window of its datagram: base-buffer's for data given to a list, above which a window costs less than the copy.
pub const COPIED_SIZE_LIMIT: usize = 1024;

/// The pieces of out-of-order data a connection keeps at most, beyond one for every [`PIECE_WINDOW_SIZE`] bytes of its window.
pub const PIECE_COUNT_LOWER_LIMIT: usize = 256;

/// The bytes of a connection's window for each further piece of out-of-order data it keeps: a piece costs about 150 bytes at most among others in its stream's map, its entry and, for one of fewer than 512 bytes, which [`SharedBuffer::keep`] copies, the block of its own, which keeps such pieces below a third of the window. A stream's map also keeps a node of about 630 bytes from its first piece for the stream's life, unless it is reset before its end is read, so pieces spread one to a stream cost about 800 bytes each. Full-sized packets need a piece for every 1,150 bytes or so.
pub const PIECE_WINDOW_SIZE: u64 = 512;

/// A stream's identifier ([§2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1)): its two low bits are its initiator, 0 for the client, and its direction, 0 for bidirectional; the rest, its sequence among the streams of its initiator and direction.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StreamId(u64);

impl StreamId {
    /// The identifier of `value`, or `None` if it is 2^62 or more, which no variable-length integer holds.
    #[inline]
    pub const fn new(value: u64) -> Option<Self> {
        if value < 1 << 62 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The identifier of the stream that `initiator` opens `sequence`th, from 0, in its direction, or `None` if it would be 2^62 or more.
    #[inline]
    pub const fn of(initiator: Role, bidirectional: bool, sequence: u64) -> Option<Self> {
        if sequence >= 1 << 60 {
            return None;
        }
        let initiator = match initiator {
            Role::Client => 0,
            Role::Server => 1,
        };
        let direction = if bidirectional { 0 } else { 2 };
        Some(Self(sequence << 2 | direction | initiator))
    }

    /// The identifier a frame carries, which as a variable-length integer is below 2^62.
    #[inline]
    pub(crate) const fn of_frame(value: u64) -> Self {
        Self(value)
    }

    /// Its value.
    #[inline]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// The endpoint that opens it.
    #[inline]
    pub const fn initiator(self) -> Role {
        if self.0 & 1 == 0 {
            Role::Client
        } else {
            Role::Server
        }
    }

    /// Whether both endpoints send on it, or only its initiator.
    #[inline]
    pub const fn is_bidirectional(self) -> bool {
        self.0 & 2 == 0
    }

    /// Its index among the streams of its initiator and direction.
    #[inline]
    pub const fn sequence(self) -> u64 {
        self.0 >> 2
    }
}

/// What a read took from a stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Read {
    /// The bytes it moved into the output.
    pub size: usize,
    /// Whether the stream has no more: every byte before its final size is read.
    pub fin: bool,
}

/// Why a stream cannot be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError {
    /// The peer reset it with this application error code ([§3.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2)): what it sent that was not yet read is gone.
    Reset(u64),
    /// No stream of this identifier receives: the peer has not opened it, or this endpoint opens it, as it does none yet.
    Unknown,
}

/// Why a frame for a stream was not taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
    /// The connection closes with this error.
    Close(TransportErrorCode),
    /// The packet is dropped unacknowledged: its data would need more pieces than the connection keeps.
    Drop,
}

impl From<TransportErrorCode> for Refused {
    fn from(code: TransportErrorCode) -> Self {
        Self::Close(code)
    }
}

/// The receiving half of a stream ([§3.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2)).
#[derive(Debug)]
struct ReceiveStream {
    /// The data received in order and not yet read, which ends at `contiguous`, and whether it may hold bytes copied into its own storage, which a read takes by exchanging lists rather than by copying them again.
    ready: BufferList,
    contiguous: u64,
    copied: bool,
    /// The data received beyond `contiguous`, by offset, without overlap, each piece starting after it and holding at least a byte: a map, so that a peer that scatters small pieces costs a logarithm of their count each, not their count.
    pending: BTreeMap<u64, SharedBuffer>,
    /// The end of the furthest data received, which the connection's window counts.
    highest: u64,
    final_size: Option<u64>,
    /// The offset the peer may send up to, as last sent to it, and the window beyond the data read that the next limit sent gives.
    limit: u64,
    window: u64,
    /// The application error code the peer reset the stream with.
    reset: Option<u64>,
    /// Whether a read has told the application that the stream ended, after which a reset changes nothing.
    finished: bool,
    /// Whether the stream waits in the connection's queue of readable streams, or of streams whose limit to send.
    readable_queued: bool,
    credit_queued: bool,
}

impl ReceiveStream {
    fn new(window: u64) -> Self {
        Self {
            ready: BufferList::new(),
            contiguous: 0,
            copied: false,
            pending: BTreeMap::new(),
            highest: 0,
            final_size: None,
            limit: window,
            window,
            reset: None,
            finished: false,
            readable_queued: false,
            credit_queued: false,
        }
    }

    /// The offset of the next byte to read.
    fn read_offset(&self) -> u64 {
        self.contiguous - self.ready.len() as u64
    }

    /// Checks that data up to `end`, ending the stream if `fin` is its final size, keeps to its final size, to its window and to the `data_left` of the connection's ([§4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1), [§4.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5)), and counts it, returning how far it moved the furthest data received, and whether it learnt the final size.
    fn account(
        &mut self,
        end: u64,
        fin: Option<u64>,
        data_left: u64,
    ) -> Result<(u64, bool), TransportErrorCode> {
        let final_size_changes = match (self.final_size, fin) {
            (Some(known), _) => end > known || fin.is_some_and(|size| size != known),
            (None, Some(size)) => size < self.highest,
            (None, None) => false,
        };
        if final_size_changes {
            return Err(TransportErrorCode::FINAL_SIZE_ERROR);
        }
        let increase = end.saturating_sub(self.highest);
        if end > self.limit || increase > data_left {
            return Err(TransportErrorCode::FLOW_CONTROL_ERROR);
        }
        let learnt = self.final_size.is_none() && fin.is_some();
        self.highest += increase;
        self.final_size = self.final_size.or(fin);
        Ok((increase, learnt))
    }

    /// Adds `datagram[range]`, at `offset` in the stream, keeping at most `piece_count_left` more pieces, returning the pieces it added less those it moved out of order, and whether it added all the data, which it did not if it needed more pieces.
    fn insert(
        &mut self,
        offset: u64,
        datagram: &SharedBuffer,
        range: Range<usize>,
        piece_count_left: usize,
    ) -> (isize, bool) {
        let end = offset + range.len() as u64;
        // The datagram's index of a stream offset within the range.
        let at = |stream_offset: u64| range.start + (stream_offset - offset) as usize;
        let mut start = offset.max(self.contiguous);
        // The data that follows what arrived in order goes straight to the reader, up to the first piece waiting.
        if start == self.contiguous && start < end {
            let stop = self
                .pending
                .first_key_value()
                .map_or(end, |(&piece, _)| piece.min(end));
            self.copied |= append(&mut self.ready, datagram, at(start)..at(stop));
            self.contiguous = stop;
            start = stop;
        }
        let mut change = 0;
        let mut complete = true;
        // The rest fills the gaps between the pieces it overlaps.
        while start < end {
            // A piece that holds `start` moves it to the piece's end.
            if let Some((&piece, data)) = self.pending.range(..=start).next_back()
                && piece + data.len() as u64 > start
            {
                start = piece + data.len() as u64;
                continue;
            }
            if change as usize >= piece_count_left {
                complete = false;
                break;
            }
            let stop = self
                .pending
                .range(start..end)
                .next()
                .map_or(end, |(&piece, _)| piece);
            let data = datagram.range(at(start)..at(stop)).keep();
            self.pending.insert(start, data);
            change += 1;
            start = stop;
        }
        // Pieces the data reached follow it to the reader: the data in order stops where the first starts, and each where the next does, if it does.
        while let Some(piece) = self.pending.first_entry()
            && *piece.key() == self.contiguous
        {
            let data = piece.remove();
            change -= 1;
            self.contiguous += data.len() as u64;
            // A list copies what it is given of at most as many bytes as this one copies of a frame's.
            self.copied |= data.len() <= COPIED_SIZE_LIMIT;
            self.ready.give(data);
        }
        (change, complete)
    }
}

/// Appends `datagram[range]` to `ready`: copied if small, and otherwise kept as a window; returns whether it copied.
#[inline]
fn append(ready: &mut BufferList, datagram: &SharedBuffer, range: Range<usize>) -> bool {
    let copied = range.len() <= COPIED_SIZE_LIMIT;
    if copied {
        ready.extend(&datagram[range]);
    } else {
        ready.push(datagram.range(range).keep());
    }
    copied
}

/// The receiving halves of the peer's streams, and how many it may open.
#[derive(Debug)]
struct Peer {
    /// This endpoint's role, whose streams these are not.
    role: Role,
    /// Bidirectional then unidirectional, each from the peer's first.
    streams: [VecDeque<ReceiveStream>; 2],
    /// How many of each the peer may open, and the window each starts with.
    count_limit: [u64; 2],
    window: [u64; 2],
}

impl Peer {
    /// The receiving half of `id`, if the peer has opened it.
    fn get(&mut self, id: StreamId) -> Option<&mut ReceiveStream> {
        if id.initiator() == self.role {
            return None;
        }
        let sequence = usize::try_from(id.sequence()).unwrap_or(usize::MAX);
        self.streams[kind(id)].get_mut(sequence)
    }

    /// The receiving half of `id`, which the peer opens, opening it and those before it of its kind ([§3.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2)): `STREAM_LIMIT_ERROR` beyond the peer's limit ([§4.6](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.6)), and `STREAM_STATE_ERROR` for a stream this endpoint opens, since it has opened none ([§19.8](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.8)).
    fn open(&mut self, id: StreamId) -> Result<&mut ReceiveStream, TransportErrorCode> {
        if id.initiator() == self.role {
            return Err(TransportErrorCode::STREAM_STATE_ERROR);
        }
        let kind = kind(id);
        if id.sequence() >= self.count_limit[kind] {
            return Err(TransportErrorCode::STREAM_LIMIT_ERROR);
        }
        // Below the limit, which fits a usize.
        let sequence = id.sequence() as usize;
        let streams = &mut self.streams[kind];
        while streams.len() <= sequence {
            streams.push_back(ReceiveStream::new(self.window[kind]));
        }
        Ok(&mut streams[sequence])
    }
}

/// The streams of a connection, and its window, which a [`Connection`](crate::connection::Connection) keeps; public, as [`Crypto`](crate::crypto::Crypto) is, for benchmarks and fuzzing of them alone.
#[derive(Debug)]
pub struct Streams {
    peer: Peer,
    /// The bytes the peer's streams have taken of the connection's window, and the bytes of it read, or dropped by a reset.
    received_size: u64,
    read_size: u64,
    /// The bytes the peer may send over every stream, as last sent to it, the window beyond the bytes read that the next limit sent gives, and whether to send one.
    data_limit: u64,
    data_window: u64,
    data_limit_pending: bool,
    /// Streams with something to read, and streams whose limit to send, each once, and how many of the latter still need one: those whose final size is not known.
    readable: VecDeque<StreamId>,
    credit: VecDeque<StreamId>,
    credit_count: usize,
    /// The pieces of out-of-order data kept, and the most to keep.
    piece_count: usize,
    piece_count_limit: usize,
}

impl Streams {
    /// The streams of an endpoint of `role` that sends `local` parameters: the windows and stream limits it gives the peer.
    pub fn new(role: Role, local: &TransportParameters) -> Self {
        let piece_count_limit = usize::try_from(local.initial_max_data / PIECE_WINDOW_SIZE)
            .unwrap_or(usize::MAX)
            .saturating_add(PIECE_COUNT_LOWER_LIMIT);
        Self {
            peer: Peer {
                role,
                streams: [VecDeque::new(), VecDeque::new()],
                // The caller chose them to keep that many streams' state in memory, about 350 bytes each and about 1 KB once data arrived out of order on them, as the parameters' documentation says, which a usize counts.
                count_limit: [
                    local.initial_max_streams_bidi,
                    local.initial_max_streams_uni,
                ]
                .map(|limit| limit.min(usize::MAX as u64)),
                window: [
                    local.initial_max_stream_data_bidi_remote,
                    local.initial_max_stream_data_uni,
                ],
            },
            received_size: 0,
            read_size: 0,
            data_limit: local.initial_max_data,
            data_window: local.initial_max_data,
            data_limit_pending: false,
            readable: VecDeque::new(),
            credit: VecDeque::new(),
            credit_count: 0,
            piece_count: 0,
            piece_count_limit,
        }
    }

    /// Takes a STREAM frame, whose data lies within `datagram`.
    ///
    /// # Panics
    ///
    /// If the frame's data does not lie within `datagram`.
    pub fn receive_stream(
        &mut self,
        frame: &StreamFrame<'_>,
        datagram: &SharedBuffer,
    ) -> Result<(), Refused> {
        let id = StreamId(frame.stream_id);
        let range = window_range(datagram, frame.data);
        let end = frame.offset + frame.data.len() as u64;
        let piece_count_left = self.piece_count_limit - self.piece_count;
        let data_left = self.data_limit - self.received_size;
        let stream = self.peer.open(id)?;
        let (increase, learnt) = stream.account(end, frame.fin.then_some(end), data_left)?;
        self.received_size += increase;
        // A stream that ends needs no more window.
        self.credit_count -= usize::from(learnt && stream.credit_queued);
        // Data after a reset is dropped (§3.2).
        if stream.reset.is_some() {
            return Ok(());
        }
        let contiguous = stream.contiguous;
        let (change, complete) = stream.insert(frame.offset, datagram, range, piece_count_left);
        // Something new to read: data, or the end, reached now or learnt now.
        if stream.contiguous > contiguous
            || (learnt && stream.final_size == Some(stream.contiguous))
        {
            queue_readable(&mut self.readable, stream, id);
        }
        self.piece_count = self.piece_count.wrapping_add_signed(change);
        if complete { Ok(()) } else { Err(Refused::Drop) }
    }

    /// Takes a RESET_STREAM frame: the stream's unread data is dropped, and counts as read for the connection's window ([§4.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5)). A reset after every byte was read changes nothing.
    pub fn receive_reset(
        &mut self,
        id: StreamId,
        error_code: u64,
        final_size: u64,
    ) -> Result<(), TransportErrorCode> {
        let data_left = self.data_limit - self.received_size;
        let stream = self.peer.open(id)?;
        let (increase, learnt) = stream.account(final_size, Some(final_size), data_left)?;
        self.received_size += increase;
        self.credit_count -= usize::from(learnt && stream.credit_queued);
        if stream.reset.is_some() || stream.finished {
            return Ok(());
        }
        let unread = final_size - stream.read_offset();
        let pieces = stream.pending.len();
        stream.ready.clear();
        stream.pending.clear();
        stream.reset = Some(error_code);
        queue_readable(&mut self.readable, stream, id);
        self.piece_count -= pieces;
        self.on_read(unread);
        Ok(())
    }

    /// Takes a STREAM_DATA_BLOCKED frame, which opens the stream, and says nothing this endpoint acts on: its credit follows the application's reads.
    pub fn receive_data_blocked(&mut self, id: StreamId) -> Result<(), TransportErrorCode> {
        self.peer.open(id).map(|_| ())
    }

    /// Takes a frame for a stream's sending half, MAX_STREAM_DATA or STOP_SENDING: one of the peer's bidirectional streams, which it opens, since this endpoint opens none and sends on none yet; `STREAM_STATE_ERROR` for one only the peer sends on (§19.5, §19.10).
    pub fn receive_for_sending(&mut self, id: StreamId) -> Result<(), TransportErrorCode> {
        if id.initiator() != self.peer.role && !id.is_bidirectional() {
            return Err(TransportErrorCode::STREAM_STATE_ERROR);
        }
        self.peer.open(id).map(|_| ())
    }

    /// Reads up to `size_limit` bytes of stream `id` into `output`, moving its windows without a copy, and queues more of the stream's window, and of the connection's, for the peer once less than half of either is left. The peer may use it once it is sent: until then, data beyond the limits sent is a FLOW_CONTROL_ERROR ([§4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1)).
    ///
    /// A read of everything into an empty `output`, of a stream holding data it copied, being small, exchanges `output` with the stream's list, so that the data is not copied again; the stream keeps `output`'s storage for what follows.
    pub fn read(
        &mut self,
        id: StreamId,
        output: &mut BufferList,
        size_limit: usize,
    ) -> Result<Read, ReadError> {
        let stream = self.peer.get(id).ok_or(ReadError::Unknown)?;
        if let Some(code) = stream.reset {
            return Err(ReadError::Reset(code));
        }
        let size = if stream.copied && output.is_empty() && stream.ready.len() <= size_limit {
            std::mem::swap(output, &mut stream.ready);
            stream.copied = false;
            output.len()
        } else {
            output.append_from(&mut stream.ready, size_limit)
        };
        let read_offset = stream.read_offset();
        let fin = stream.final_size == Some(read_offset);
        stream.finished |= fin;
        if size == 0 {
            return Ok(Read { size, fin });
        }
        // A stream whose final size is known needs no more; one queued already gets the limit of the reads up to when it is sent.
        if stream.final_size.is_none()
            && !stream.credit_queued
            && stream.limit - read_offset < stream.window / 2
        {
            stream.credit_queued = true;
            self.credit.push_back(id);
            self.credit_count += 1;
        }
        self.on_read(size as u64);
        Ok(Read { size, fin })
    }

    /// Counts `size` more bytes of the connection's window as read, queuing more for the peer once less than half is left.
    fn on_read(&mut self, size: u64) {
        self.read_size += size;
        self.data_limit_pending |= self.data_limit - self.read_size < self.data_window / 2;
    }

    /// The next stream with something to read that got it since it was last given: data, its end, or its reset.
    pub fn readable(&mut self) -> Option<StreamId> {
        let id = self.readable.pop_front()?;
        self.peer
            .get(id)
            .expect("a stream queued is open")
            .readable_queued = false;
        Some(id)
    }

    /// The connection's limit to send in MAX_DATA, if one is queued: its window beyond the bytes read.
    pub fn data_limit_to_send(&self) -> Option<u64> {
        self.data_limit_pending
            .then_some(self.read_size + self.data_window)
    }

    /// Whether there is a limit to send, for the connection or a stream.
    pub fn has_credit_to_send(&self) -> bool {
        self.data_limit_pending || self.credit_count != 0
    }

    /// The streams whose limit to send in MAX_STREAM_DATA, in order, with the limit, its window beyond the data read, or `None` for one whose final size became known after it was queued, which needs none and stays queued until it is passed over with the limits sent after it.
    pub fn stream_limits_to_send(&self) -> impl Iterator<Item = (StreamId, Option<u64>)> + '_ {
        self.credit.iter().map(move |&id| {
            let stream = &self.peer.streams[kind(id)][id.sequence() as usize];
            let limit = stream.read_offset() + stream.window;
            (id, stream.final_size.is_none().then_some(limit))
        })
    }

    /// Takes the sending of the limits a packet carried, from which the peer may use them: the connection's, if `data_limit` and one was to send, and the first `stream_count` streams' from [`stream_limits_to_send`](Self::stream_limits_to_send), with nothing read since they were given.
    ///
    /// # Panics
    ///
    /// If `stream_count` is more than the streams queued.
    pub fn on_credit_sent(&mut self, data_limit: bool, stream_count: usize) {
        if data_limit && self.data_limit_pending {
            self.data_limit = self.read_size + self.data_window;
            self.data_limit_pending = false;
        }
        for _ in 0..stream_count {
            let id = self.credit.pop_front().expect("a limit sent was queued");
            let stream = self.peer.get(id).expect("a stream queued is open");
            stream.credit_queued = false;
            if stream.final_size.is_none() {
                stream.limit = stream.read_offset() + stream.window;
                self.credit_count -= 1;
            }
        }
    }
}

/// Queues `stream`, of identifier `id`, in `readable`, unless it waits there already.
fn queue_readable(readable: &mut VecDeque<StreamId>, stream: &mut ReceiveStream, id: StreamId) {
    if !stream.readable_queued {
        stream.readable_queued = true;
        readable.push_back(id);
    }
}

/// The index of `id`'s kind among a peer's streams.
fn kind(id: StreamId) -> usize {
    usize::from(!id.is_bidirectional())
}

/// Where `data`, a slice of `datagram`, lies in it.
fn window_range(datagram: &SharedBuffer, data: &[u8]) -> Range<usize> {
    let start = (data.as_ptr() as usize)
        .checked_sub(datagram.as_ptr() as usize)
        .filter(|start| start + data.len() <= datagram.len())
        .expect("a frame's data lies within the datagram it was parsed from");
    start..start + data.len()
}
