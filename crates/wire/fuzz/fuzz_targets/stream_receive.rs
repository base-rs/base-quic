// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A server's streams take arbitrary STREAM and RESET_STREAM frames from the client, around the application's reads and the sending of the limits those give, checked against a model of RFC 9000's rules: the errors each frame must close the connection with, reads that give each stream's bytes in order and no others, the limits to send, and the streams given as readable. A packet dropped for needing too many pieces of out-of-order data may have taken any part of its data, so the model keeps what frames that were taken covered, and what every frame did, and a read must lie between the two. Datagrams come from a pool of four slots, which the fuzzer may hold, so that windows of them are kept both ways: as they are, and copied.

#![no_main]

use base_buffer::{BufferList, OwnedBuffer, SharedBuffer, SlotPool};
use base_quic::TransportErrorCode;
use base_quic::frame::StreamFrame;
use base_quic::stream::{
    PIECE_COUNT_LOWER_LIMIT, PIECE_WINDOW_SIZE, Read, ReadError, Refused, StreamId, Streams,
};
use base_quic::transport_parameters::{Role, TransportParameters};
use libfuzzer_sys::fuzz_target;
use std::collections::{BTreeSet, VecDeque};

const DATA_WINDOW: u64 = 8000;
const STREAM_WINDOW: u64 = 3000;
/// Each of the client's kinds of stream it may open.
const STREAM_COUNT_LIMIT: u64 = 2;
/// Offsets are below this, and frames at most `FRAME_SIZE_LIMIT` bytes.
const OFFSET_LIMIT: u64 = 1 << 14;
const FRAME_SIZE_LIMIT: usize = 2000;
const SIZE: usize = OFFSET_LIMIT as usize + FRAME_SIZE_LIMIT;
/// The bytes before a frame's data in its datagram.
const HEADER_SIZE: usize = 3;

/// The identifiers a frame may name: the client's first two streams of each kind, one beyond its limit, and one the server would open.
const IDENTIFIERS: [u64; 6] = [0, 4, 2, 6, 8, 1];

/// The byte at `offset` of stream `id`.
fn content(id: u64, offset: u64) -> u8 {
    (offset ^ offset >> 8 ^ id.wrapping_mul(0x35)) as u8
}

/// What the model knows of a stream.
struct Model {
    /// The bytes that frames the streams took carried, and that any frame did.
    taken: Vec<bool>,
    carried: Vec<bool>,
    /// Where any frame carried for the stream, before it was reset, started or ended: each piece kept out of order starts at one, since it starts where a frame does, or where another piece ends, which is where a frame does or another piece starts.
    boundaries: BTreeSet<u64>,
    highest: u64,
    final_size: Option<u64>,
    read_offset: u64,
    /// The limit last sent, and whether one is queued to send.
    limit: u64,
    credit_queued: bool,
    reset: Option<u64>,
    /// Whether a read told the application of the end.
    finished: bool,
    /// Whether something surely arrived since the stream was last given as readable, and whether something may have.
    surely_new: bool,
    maybe_new: bool,
}

impl Model {
    fn new() -> Self {
        Self {
            taken: vec![false; SIZE],
            carried: vec![false; SIZE],
            boundaries: BTreeSet::new(),
            highest: 0,
            final_size: None,
            read_offset: 0,
            limit: STREAM_WINDOW,
            credit_queued: false,
            reset: None,
            finished: false,
            surely_new: false,
            maybe_new: false,
        }
    }

    /// The end of the bytes from the start that `covered` holds without a gap.
    fn contiguous(covered: &[bool]) -> u64 {
        covered.iter().position(|byte| !byte).unwrap_or(SIZE) as u64
    }
}

/// The streams and the model of them, with the connection's window.
struct Harness {
    streams: Streams,
    models: [Model; 4],
    /// How many of each kind the client opened.
    opened: [u64; 2],
    received_size: u64,
    read_size: u64,
    data_limit: u64,
    data_limit_queued: bool,
    /// The streams queued to send a limit for, in order.
    credit: Vec<usize>,
    /// Bytes out of order in every frame, an upper bound on the pieces kept.
    piece_count_limit: usize,
    pool: SlotPool,
    held: VecDeque<SharedBuffer>,
    reader: BufferList,
}

/// The model's index of `id`, if it is one of the four streams the client may open.
fn index(id: u64) -> Option<usize> {
    (id & 1 == 0 && id >> 2 < STREAM_COUNT_LIMIT)
        .then(|| (id >> 1 & 1) as usize * 2 + (id >> 2) as usize)
}

impl Harness {
    fn new() -> Self {
        let parameters = TransportParameters {
            initial_max_data: DATA_WINDOW,
            initial_max_stream_data_bidi_remote: STREAM_WINDOW,
            initial_max_stream_data_uni: STREAM_WINDOW,
            initial_max_streams_bidi: STREAM_COUNT_LIMIT,
            initial_max_streams_uni: STREAM_COUNT_LIMIT,
            ..TransportParameters::default()
        };
        Self {
            streams: Streams::new(Role::Server, &parameters),
            models: [(); 4].map(|()| Model::new()),
            opened: [0; 2],
            received_size: 0,
            read_size: 0,
            data_limit: DATA_WINDOW,
            data_limit_queued: false,
            credit: Vec::new(),
            piece_count_limit: PIECE_COUNT_LOWER_LIMIT + (DATA_WINDOW / PIECE_WINDOW_SIZE) as usize,
            pool: SlotPool::new(4, HEADER_SIZE + FRAME_SIZE_LIMIT).unwrap(),
            held: VecDeque::new(),
            reader: BufferList::new(),
        }
    }

    /// The error that opening `id`, or naming it in a frame, closes the connection with; otherwise opens it in the model.
    fn open(&mut self, id: u64) -> Result<usize, TransportErrorCode> {
        if id & 1 == 1 {
            return Err(TransportErrorCode::STREAM_STATE_ERROR);
        }
        let Some(index) = index(id) else {
            return Err(TransportErrorCode::STREAM_LIMIT_ERROR);
        };
        let kind = (id >> 1 & 1) as usize;
        self.opened[kind] = self.opened[kind].max((id >> 2) + 1);
        Ok(index)
    }

    /// The error that data of the stream at `index` up to `end`, its final size if `fin`, closes the connection with; otherwise counts it.
    fn account(&mut self, index: usize, end: u64, fin: bool) -> Result<bool, TransportErrorCode> {
        let model = &mut self.models[index];
        let final_size_changes = match model.final_size {
            Some(known) => end > known || (fin && end != known),
            None => fin && end < model.highest,
        };
        if final_size_changes {
            return Err(TransportErrorCode::FINAL_SIZE_ERROR);
        }
        let increase = end.saturating_sub(model.highest);
        if end > model.limit || increase > self.data_limit - self.received_size {
            return Err(TransportErrorCode::FLOW_CONTROL_ERROR);
        }
        let learnt = model.final_size.is_none() && fin;
        model.highest += increase;
        if fin {
            model.final_size = Some(end);
        }
        self.received_size += increase;
        Ok(learnt)
    }

    /// A datagram whose bytes after the first three are stream `id`'s from `offset`, for `size` bytes: from the pool if a slot is free, otherwise of its own.
    fn datagram(&mut self, id: u64, offset: u64, size: usize) -> SharedBuffer {
        let mut buffer = match self.pool.try_acquire() {
            Some(mut slot) => {
                slot.truncate(HEADER_SIZE + size);
                slot
            }
            None => OwnedBuffer::from(vec![0; HEADER_SIZE + size]),
        };
        let bytes = buffer.data_mut();
        bytes[..HEADER_SIZE].fill(0xee);
        for (at, byte) in bytes[HEADER_SIZE..].iter_mut().enumerate() {
            *byte = content(id, offset + at as u64);
        }
        buffer.share()
    }

    /// Gives a STREAM frame; `None` once the connection closes.
    fn stream(&mut self, id: u64, offset: u64, size: usize, fin: bool, hold: bool) -> Option<()> {
        let datagram = self.datagram(id, offset, size);
        let frame = StreamFrame {
            stream_id: id,
            offset,
            data: &datagram[HEADER_SIZE..],
            fin,
        };
        let result = self.streams.receive_stream(&frame, &datagram);
        if hold {
            self.held.push_back(datagram);
            if self.held.len() > 3 {
                self.held.pop_front();
            }
        }
        let end = offset + size as u64;
        let expected = self
            .open(id)
            .and_then(|index| self.account(index, end, fin).map(|learnt| (index, learnt)));
        let (index, learnt) = match expected {
            Err(code) => {
                assert_eq!(result, Err(Refused::Close(code)));
                return None;
            }
            Ok(expected) => expected,
        };
        let model = &mut self.models[index];
        if model.reset.is_some() {
            assert_eq!(result, Ok(()));
            return Some(());
        }
        let range = offset as usize..end as usize;
        let taken_before = Model::contiguous(&model.taken);
        let carried_before = Model::contiguous(&model.carried);
        model.carried[range.clone()].fill(true);
        model.boundaries.extend([offset, end]);
        match result {
            Ok(()) => model.taken[range].fill(true),
            Err(Refused::Drop) => {
                // Dropped only once the pieces kept, on streams not reset, which free theirs, are at their limit: each starts at a boundary beyond the data taken in order, which the streams' own data in order reaches at least.
                let boundary_count: usize = self
                    .models
                    .iter()
                    .filter(|model| model.reset.is_none())
                    .map(|model| {
                        let contiguous = Model::contiguous(&model.taken);
                        model.boundaries.range(contiguous + 1..).count()
                    })
                    .sum();
                assert!(
                    boundary_count >= self.piece_count_limit,
                    "dropped with pieces at {boundary_count} boundaries at most"
                );
            }
            Err(Refused::Close(code)) => panic!("closed with {code:?}, not predicted"),
        }
        let model = &mut self.models[index];
        let taken = Model::contiguous(&model.taken);
        let carried = Model::contiguous(&model.carried);
        // The streams' data in order ends between what the frames taken and those carried reach: it surely moved on if the first now passes where the second was, and may have if the frame reaches past where the first was.
        model.surely_new |= taken > carried_before || (learnt && model.final_size == Some(taken));
        model.maybe_new |= (end > taken_before && offset <= carried)
            || (learnt && model.final_size.is_some_and(|size| size <= carried));
        Some(())
    }

    /// Gives a RESET_STREAM frame; `None` once the connection closes.
    fn reset(&mut self, id: u64, error_code: u64, final_size: u64) -> Option<()> {
        let result = self
            .streams
            .receive_reset(StreamId::new(id).unwrap(), error_code, final_size);
        let expected = self
            .open(id)
            .and_then(|index| self.account(index, final_size, true).map(|_| index));
        let index = match expected {
            Err(code) => {
                assert_eq!(result, Err(code));
                return None;
            }
            Ok(index) => index,
        };
        assert_eq!(result, Ok(()));
        let model = &mut self.models[index];
        if model.reset.is_none() && !model.finished {
            model.reset = Some(error_code);
            model.surely_new = true;
            model.maybe_new = true;
            let unread = final_size - model.read_offset;
            self.on_read(unread);
        }
        Some(())
    }

    fn on_read(&mut self, size: u64) {
        self.read_size += size;
        self.data_limit_queued |= self.data_limit - self.read_size < DATA_WINDOW / 2;
    }

    /// Reads up to `size_limit` bytes of stream `id`.
    fn read(&mut self, id: u64, size_limit: usize) {
        let result = self
            .streams
            .read(StreamId::new(id).unwrap(), &mut self.reader, size_limit);
        let opened = index(id).filter(|_| (id >> 2) < self.opened[(id >> 1 & 1) as usize]);
        let Some(index) = opened else {
            assert_eq!(result, Err(ReadError::Unknown));
            return;
        };
        let model = &mut self.models[index];
        if let Some(code) = model.reset {
            assert_eq!(result, Err(ReadError::Reset(code)));
            return;
        }
        let Ok(Read { size, fin }) = result else {
            panic!("a stream opened and not reset is read: {result:?}");
        };
        let mut at = model.read_offset;
        for segment in self.reader.segments() {
            for &byte in segment {
                assert_eq!(byte, content(id, at), "byte {at} of stream {id}");
                at += 1;
            }
        }
        assert_eq!(at - model.read_offset, size as u64);
        self.reader.clear();
        // Every byte in order of the frames taken is ready, and none beyond those that any frame carried.
        let taken = Model::contiguous(&model.taken);
        let carried = Model::contiguous(&model.carried);
        assert!(at <= carried);
        assert!(
            size == size_limit || at >= taken,
            "read to {at} of {taken} taken"
        );
        model.read_offset = at;
        assert_eq!(fin, model.final_size == Some(at));
        model.finished |= fin;
        if size == 0 {
            return;
        }
        if model.final_size.is_none()
            && !model.credit_queued
            && model.limit - at < STREAM_WINDOW / 2
        {
            model.credit_queued = true;
            self.credit.push(index);
        }
        self.on_read(size as u64);
    }

    /// Checks the limits to send, and sends the connection's if `data_limit` and the first of the streams', up to `stream_count`.
    fn send_credit(&mut self, data_limit: bool, stream_count: usize) {
        let expected_data = self
            .data_limit_queued
            .then_some(self.read_size + DATA_WINDOW);
        assert_eq!(self.streams.data_limit_to_send(), expected_data);
        let expected: Vec<_> = self
            .credit
            .iter()
            .map(|&index| {
                let id = IDENTIFIERS[index];
                let model = &self.models[index];
                let limit = model
                    .final_size
                    .is_none()
                    .then_some(model.read_offset + STREAM_WINDOW);
                (StreamId::new(id).unwrap(), limit)
            })
            .collect();
        let limits: Vec<_> = self.streams.stream_limits_to_send().collect();
        assert_eq!(limits, expected);
        assert_eq!(
            self.streams.has_credit_to_send(),
            expected_data.is_some() || expected.iter().any(|(_, limit)| limit.is_some())
        );
        let data_limit = data_limit && expected_data.is_some();
        let stream_count = stream_count.min(expected.len());
        self.streams.on_credit_sent(data_limit, stream_count);
        if data_limit {
            self.data_limit = self.read_size + DATA_WINDOW;
            self.data_limit_queued = false;
        }
        for index in self.credit.drain(..stream_count) {
            let model = &mut self.models[index];
            model.credit_queued = false;
            if model.final_size.is_none() {
                model.limit = model.read_offset + STREAM_WINDOW;
            }
        }
    }

    /// Takes every stream given as readable: each at most once, only one to which something may have arrived, and every one to which something surely did.
    fn drain_readable(&mut self) {
        let mut given = [false; 4];
        while let Some(stream) = self.streams.readable() {
            let index = index(stream.value()).expect("a readable stream is one the client opens");
            assert!(!given[index], "stream {} given twice", stream.value());
            given[index] = true;
            assert!(
                self.models[index].maybe_new,
                "stream {} given with nothing new",
                stream.value()
            );
        }
        for (model, given) in self.models.iter_mut().zip(given) {
            assert!(given || !model.surely_new);
            model.surely_new = false;
            model.maybe_new = false;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut harness = Harness::new();
    // Each record of six bytes is an operation: its kind and stream in the first, and its arguments in the rest.
    for record in data.as_chunks::<6>().0 {
        let id = IDENTIFIERS[usize::from(record[0] >> 3) % IDENTIFIERS.len()];
        let offset = u64::from(u16::from_le_bytes([record[1], record[2]])) % OFFSET_LIMIT;
        let size = usize::from(u16::from_le_bytes([record[3], record[4]])) % (FRAME_SIZE_LIMIT + 1);
        let flags = record[5];
        let open = match record[0] & 7 {
            0..=2 => harness.stream(id, offset, size, flags & 1 != 0, flags & 2 != 0),
            3 => harness.reset(id, u64::from(flags), offset),
            4 | 5 => {
                harness.read(id, size);
                Some(())
            }
            6 => {
                harness.send_credit(flags & 1 != 0, usize::from(flags >> 1));
                Some(())
            }
            _ => {
                harness.drain_readable();
                Some(())
            }
        };
        if open.is_none() {
            break;
        }
    }
    harness.drain_readable();
});
