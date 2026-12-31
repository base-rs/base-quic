// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

use super::*;
use base_buffer::SlotPool;

/// The byte at `offset` of every stream in these tests.
fn content(offset: u64) -> u8 {
    (offset ^ (offset >> 8)) as u8
}

/// A datagram holding a stream's bytes from `offset`, for `size` bytes, after three bytes of something else, as a frame's data follows its header.
fn datagram(offset: u64, size: usize) -> SharedBuffer {
    let mut bytes = vec![0xee; 3];
    bytes.extend((offset..offset + size as u64).map(content));
    SharedBuffer::from(bytes)
}

const CLIENT_BIDI: u64 = 0;
const CLIENT_UNI: u64 = 2;
const SERVER_BIDI: u64 = 1;

fn id(value: u64) -> StreamId {
    StreamId::new(value).unwrap()
}

/// A server's streams, which the client opens: 2 of each kind, with windows of 4,000 bytes for each stream and 10,000 for the connection.
fn streams() -> Streams {
    Streams::new(
        Role::Server,
        &TransportParameters {
            initial_max_data: 10_000,
            initial_max_stream_data_bidi_remote: 4000,
            initial_max_stream_data_uni: 4000,
            initial_max_streams_bidi: 2,
            initial_max_streams_uni: 2,
            ..TransportParameters::default()
        },
    )
}

/// Gives `streams` a STREAM frame of stream `stream` with its bytes from `offset`, for `size` bytes, ending the stream if `fin`, from a datagram of its own.
fn receive(
    streams: &mut Streams,
    stream: u64,
    offset: u64,
    size: usize,
    fin: bool,
) -> Result<(), Refused> {
    let datagram = datagram(offset, size);
    receive_in(streams, &datagram, stream, offset, fin)
}

/// Gives `streams` a STREAM frame of the bytes of `datagram` after its first three.
fn receive_in(
    streams: &mut Streams,
    datagram: &SharedBuffer,
    stream: u64,
    offset: u64,
    fin: bool,
) -> Result<(), Refused> {
    let frame = StreamFrame {
        stream_id: stream,
        offset,
        data: &datagram[3..],
        fin,
    };
    streams.receive_stream(&frame, datagram)
}

/// Reads all of stream `stream`, checking its bytes, which start at `offset`.
fn read_all(streams: &mut Streams, stream: u64, offset: u64) -> (Vec<u8>, Read) {
    let mut output = BufferList::new();
    let read = streams.read(id(stream), &mut output, usize::MAX).unwrap();
    let mut bytes = Vec::new();
    for segment in output.segments() {
        bytes.extend_from_slice(segment);
    }
    let expected: Vec<u8> = (offset..offset + bytes.len() as u64).map(content).collect();
    assert_eq!(bytes, expected);
    assert_eq!(read.size, bytes.len());
    (bytes, read)
}

#[test]
fn identifiers_name_their_initiator_direction_and_sequence() {
    let stream = StreamId::of(Role::Server, false, 5).unwrap();
    assert_eq!(stream.value(), 5 << 2 | 2 | 1);
    assert_eq!(stream.initiator(), Role::Server);
    assert!(!stream.is_bidirectional());
    assert_eq!(stream.sequence(), 5);
    let stream = StreamId::of(Role::Client, true, 0).unwrap();
    assert_eq!(stream, id(0));
    assert_eq!(stream.initiator(), Role::Client);
    assert!(stream.is_bidirectional());
    assert_eq!(StreamId::of(Role::Client, true, 1 << 60), None);
    assert_eq!(StreamId::new(1 << 62), None);
    assert_eq!(
        StreamId::new((1 << 62) - 1).unwrap().sequence(),
        (1 << 60) - 1
    );
}

#[test]
fn large_data_in_order_is_read_from_its_datagram_and_small_data_is_copied() {
    let mut streams = streams();
    let large = datagram(0, 1200);
    receive_in(&mut streams, &large, CLIENT_BIDI, 0, false).unwrap();
    let small = datagram(1200, 100);
    receive_in(&mut streams, &small, CLIENT_BIDI, 1200, false).unwrap();
    assert_eq!(streams.readable(), Some(id(CLIENT_BIDI)));
    assert_eq!(streams.readable(), None);
    let mut output = BufferList::new();
    let read = streams
        .read(id(CLIENT_BIDI), &mut output, usize::MAX)
        .unwrap();
    assert_eq!(
        read,
        Read {
            size: 1300,
            fin: false
        }
    );
    let segments: Vec<&[u8]> = output.segments().collect();
    assert_eq!(segments.len(), 2);
    // The window is the datagram's own bytes; the small piece is a copy.
    assert_eq!(segments[0].as_ptr(), large[3..].as_ptr());
    assert_eq!(segments[0].len(), 1200);
    assert_ne!(segments[1].as_ptr(), small[3..].as_ptr());
    assert_eq!(segments[1], &small[3..]);
}

#[test]
fn small_data_is_copied_once_and_read_without_another() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_UNI, 0, 100, false).unwrap();
    let stored = streams.peer.streams[1][0]
        .ready
        .segments()
        .next()
        .unwrap()
        .as_ptr();
    let mut output = BufferList::new();
    streams
        .read(id(CLIENT_UNI), &mut output, usize::MAX)
        .unwrap();
    assert_eq!(output.segments().next().unwrap().as_ptr(), stored);
    // The stream takes the reader's storage, and the reader its own again once it reads into an empty list again.
    output.clear();
    receive(&mut streams, CLIENT_UNI, 100, 100, false).unwrap();
    let mut second = BufferList::new();
    streams
        .read(id(CLIENT_UNI), &mut second, usize::MAX)
        .unwrap();
    assert_eq!(second.segments().next().unwrap(), &datagram(100, 100)[3..]);
    // Into a list holding something, it is copied.
    receive(&mut streams, CLIENT_UNI, 200, 100, false).unwrap();
    streams
        .read(id(CLIENT_UNI), &mut second, usize::MAX)
        .unwrap();
    assert_eq!(second.len(), 200);
}

#[test]
fn a_small_piece_taken_in_order_is_read_without_another_copy() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_UNI, 1100, 50, false).unwrap();
    // A window, and then the piece, which the stream's list copies.
    receive(&mut streams, CLIENT_UNI, 0, 1100, false).unwrap();
    let stored: Vec<_> = streams.peer.streams[1][0]
        .ready
        .segments()
        .map(<[u8]>::as_ptr)
        .collect();
    assert_eq!(stored.len(), 2);
    let mut output = BufferList::new();
    streams
        .read(id(CLIENT_UNI), &mut output, usize::MAX)
        .unwrap();
    let read: Vec<_> = output.segments().map(<[u8]>::as_ptr).collect();
    assert_eq!(read, stored);
}

#[test]
fn a_window_of_a_pool_with_no_slot_free_is_copied() {
    let pool = SlotPool::new(1, 2048).unwrap();
    let mut slot = pool.try_acquire().unwrap();
    slot.truncate(1203);
    slot.data_mut()[3..].copy_from_slice(&datagram(0, 1200)[3..]);
    let shared = slot.share();
    let mut streams = streams();
    receive_in(&mut streams, &shared, CLIENT_BIDI, 0, false).unwrap();
    let mut output = BufferList::new();
    streams
        .read(id(CLIENT_BIDI), &mut output, usize::MAX)
        .unwrap();
    let segment = output.segments().next().unwrap();
    assert_ne!(segment.as_ptr(), shared[3..].as_ptr());
    assert_eq!(segment, &shared[3..]);
    drop(shared);
    // Copied, the data holds no slot.
    assert_eq!(pool.available_count(), 1);
}

#[test]
fn data_out_of_order_waits_for_the_data_before_it() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_UNI, 2000, 1100, false).unwrap();
    receive(&mut streams, CLIENT_UNI, 1000, 500, false).unwrap();
    assert_eq!(streams.readable(), None);
    assert_eq!(
        read_all(&mut streams, CLIENT_UNI, 0).1,
        Read {
            size: 0,
            fin: false
        }
    );
    receive(&mut streams, CLIENT_UNI, 0, 1000, false).unwrap();
    assert_eq!(streams.readable(), Some(id(CLIENT_UNI)));
    assert_eq!(read_all(&mut streams, CLIENT_UNI, 0).1.size, 1500);
    receive(&mut streams, CLIENT_UNI, 1500, 500, false).unwrap();
    assert_eq!(read_all(&mut streams, CLIENT_UNI, 1500).1.size, 1600);
    assert_eq!(streams.piece_count, 0);
}

#[test]
fn overlapping_and_repeated_data_is_taken_once() {
    let mut streams = streams();
    // Pieces at 100..200 and 300..400, then a frame over both and the gaps around them, then repeats.
    receive(&mut streams, CLIENT_BIDI, 100, 100, false).unwrap();
    receive(&mut streams, CLIENT_BIDI, 300, 100, false).unwrap();
    receive(&mut streams, CLIENT_BIDI, 50, 400, false).unwrap();
    assert_eq!(streams.piece_count, 5);
    receive(&mut streams, CLIENT_BIDI, 120, 10, false).unwrap();
    receive(&mut streams, CLIENT_BIDI, 0, 60, false).unwrap();
    assert_eq!(streams.piece_count, 0);
    assert_eq!(read_all(&mut streams, CLIENT_BIDI, 0).1.size, 450);
    receive(&mut streams, CLIENT_BIDI, 0, 450, false).unwrap();
    assert_eq!(read_all(&mut streams, CLIENT_BIDI, 450).1.size, 0);
    receive(&mut streams, CLIENT_BIDI, 440, 20, false).unwrap();
    assert_eq!(read_all(&mut streams, CLIENT_BIDI, 450).1.size, 10);
}

#[test]
fn a_piece_reached_part_way_gives_its_rest() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 100, 100, false).unwrap();
    // The in-order data stops at the piece; the frame's part over it is the piece's already.
    receive(&mut streams, CLIENT_BIDI, 0, 150, false).unwrap();
    assert_eq!(read_all(&mut streams, CLIENT_BIDI, 0).1.size, 200);
}

#[test]
fn the_end_of_a_stream_is_read_once_every_byte_before_it_is() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_UNI, 100, 50, true).unwrap();
    assert_eq!(streams.readable(), None);
    receive(&mut streams, CLIENT_UNI, 0, 100, false).unwrap();
    assert_eq!(streams.readable(), Some(id(CLIENT_UNI)));
    let mut output = BufferList::new();
    let read = streams.read(id(CLIENT_UNI), &mut output, 120).unwrap();
    assert_eq!(
        read,
        Read {
            size: 120,
            fin: false
        }
    );
    let read = streams.read(id(CLIENT_UNI), &mut output, 120).unwrap();
    assert_eq!(
        read,
        Read {
            size: 30,
            fin: true
        }
    );
    assert_eq!(
        streams.read(id(CLIENT_UNI), &mut output, 1),
        Ok(Read { size: 0, fin: true })
    );
}

#[test]
fn an_empty_frame_that_ends_a_stream_makes_it_readable() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 0, 10, false).unwrap();
    assert_eq!(streams.readable(), Some(id(CLIENT_BIDI)));
    read_all(&mut streams, CLIENT_BIDI, 0);
    receive(&mut streams, CLIENT_BIDI, 10, 0, true).unwrap();
    assert_eq!(streams.readable(), Some(id(CLIENT_BIDI)));
    assert_eq!(
        read_all(&mut streams, CLIENT_BIDI, 10).1,
        Read { size: 0, fin: true }
    );
    // Learning it again is nothing new.
    receive(&mut streams, CLIENT_BIDI, 10, 0, true).unwrap();
    assert_eq!(streams.readable(), None);
}

#[test]
fn a_stream_is_queued_again_for_what_arrives_after_it_was_given() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 0, 10, false).unwrap();
    receive(&mut streams, CLIENT_UNI, 0, 10, false).unwrap();
    receive(&mut streams, CLIENT_BIDI, 10, 10, false).unwrap();
    assert_eq!(streams.readable(), Some(id(CLIENT_BIDI)));
    // Data arriving after it was given, unread or not, queues it again.
    receive(&mut streams, CLIENT_BIDI, 20, 10, false).unwrap();
    assert_eq!(streams.readable(), Some(id(CLIENT_UNI)));
    assert_eq!(streams.readable(), Some(id(CLIENT_BIDI)));
    assert_eq!(streams.readable(), None);
    // Data that fills nothing in order does not.
    receive(&mut streams, CLIENT_BIDI, 100, 10, false).unwrap();
    assert_eq!(streams.readable(), None);
}

#[test]
fn a_final_size_may_not_change_nor_be_passed() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 0, 100, true).unwrap();
    let error = Err(Refused::Close(TransportErrorCode::FINAL_SIZE_ERROR));
    assert_eq!(receive(&mut streams, CLIENT_BIDI, 90, 20, false), error);
    assert_eq!(receive(&mut streams, CLIENT_BIDI, 0, 90, true), error);
    assert_eq!(receive(&mut streams, CLIENT_BIDI, 50, 50, true), Ok(()));
    let mut streams = self::streams();
    receive(&mut streams, CLIENT_UNI, 0, 100, false).unwrap();
    assert_eq!(receive(&mut streams, CLIENT_UNI, 0, 50, true), error);
    assert_eq!(
        streams.receive_reset(id(CLIENT_UNI), 7, 99),
        Err(TransportErrorCode::FINAL_SIZE_ERROR)
    );
    receive(&mut streams, CLIENT_BIDI, 0, 10, true).unwrap();
    assert_eq!(
        streams.receive_reset(id(CLIENT_BIDI), 7, 11),
        Err(TransportErrorCode::FINAL_SIZE_ERROR)
    );
}

#[test]
fn data_past_a_window_closes_the_connection() {
    let error = Err(Refused::Close(TransportErrorCode::FLOW_CONTROL_ERROR));
    let mut streams = streams();
    assert_eq!(receive(&mut streams, CLIENT_BIDI, 3999, 2, false), error);
    let mut streams = self::streams();
    receive(&mut streams, CLIENT_BIDI, 3000, 1000, false).unwrap();
    receive(&mut streams, CLIENT_UNI, 3000, 1000, false).unwrap();
    receive(&mut streams, 4, 0, 2000, false).unwrap();
    // 10,000 bytes of the connection's window are taken, by the furthest offsets.
    assert_eq!(receive(&mut streams, 4, 2000, 1, false), error);
    assert_eq!(
        streams.receive_reset(id(4), 0, 2001),
        Err(TransportErrorCode::FLOW_CONTROL_ERROR)
    );
    assert_eq!(receive(&mut streams, 4, 0, 2000, true), Ok(()));
    let mut streams = self::streams();
    assert_eq!(
        streams.receive_reset(id(CLIENT_BIDI), 0, 4001),
        Err(TransportErrorCode::FLOW_CONTROL_ERROR)
    );
}

#[test]
fn reading_past_half_a_window_gives_more_once_sent() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 0, 2000, false).unwrap();
    let mut output = BufferList::new();
    streams.read(id(CLIENT_BIDI), &mut output, 2000).unwrap();
    // Exactly half is left: nothing yet.
    assert!(!streams.has_credit_to_send());
    receive(&mut streams, CLIENT_BIDI, 2000, 1, false).unwrap();
    streams.read(id(CLIENT_BIDI), &mut output, 1).unwrap();
    assert!(streams.has_credit_to_send());
    assert_eq!(streams.data_limit_to_send(), None);
    let limits: Vec<_> = streams.stream_limits_to_send().collect();
    assert_eq!(limits, [(id(CLIENT_BIDI), Some(6001))]);
    // The connection's limit, with none to send, does not move when a packet is said to carry it.
    streams.on_credit_sent(true, 0);
    assert_eq!(streams.data_limit, 10_000);
    // The peer may not use a limit not yet sent.
    assert_eq!(
        receive(&mut streams, CLIENT_BIDI, 2001, 2000, false),
        Err(Refused::Close(TransportErrorCode::FLOW_CONTROL_ERROR))
    );
    // More reads before it is sent move it on, without queuing the stream again.
    receive(&mut streams, CLIENT_BIDI, 2001, 1999, false).unwrap();
    streams.read(id(CLIENT_BIDI), &mut output, 1999).unwrap();
    let limits: Vec<_> = streams.stream_limits_to_send().collect();
    assert_eq!(limits, [(id(CLIENT_BIDI), Some(8000))]);
    // The connection's window has 10,000 bytes, of which 5,000 are read: exactly half left, so nothing yet; then 5,001, under half.
    receive(&mut streams, CLIENT_UNI, 0, 1001, false).unwrap();
    streams.read(id(CLIENT_UNI), &mut output, 1000).unwrap();
    assert_eq!(streams.data_limit_to_send(), None);
    streams.read(id(CLIENT_UNI), &mut output, 1).unwrap();
    assert_eq!(streams.data_limit_to_send(), Some(15_001));
    streams.on_credit_sent(true, 1);
    assert!(!streams.has_credit_to_send());
    // Sent, the stream's limit is 8,000: data up to it is taken, and none beyond.
    receive(&mut streams, CLIENT_BIDI, 4000, 4000, false).unwrap();
    assert_eq!(
        receive(&mut streams, CLIENT_BIDI, 8000, 1, false),
        Err(Refused::Close(TransportErrorCode::FLOW_CONTROL_ERROR))
    );
}

#[test]
fn a_stream_whose_end_is_known_needs_no_more_window() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 0, 2001, false).unwrap();
    let mut output = BufferList::new();
    streams.read(id(CLIENT_BIDI), &mut output, 2001).unwrap();
    receive(&mut streams, CLIENT_UNI, 0, 2100, true).unwrap();
    streams.read(id(CLIENT_UNI), &mut output, 2100).unwrap();
    let limits: Vec<_> = streams.stream_limits_to_send().collect();
    assert_eq!(limits, [(id(CLIENT_BIDI), Some(6001))]);
    // One whose end was learnt after it was queued needs none, and is skipped with the next sent.
    receive(&mut streams, CLIENT_BIDI, 2001, 0, true).unwrap();
    assert!(!streams.has_credit_to_send());
    receive(&mut streams, 4, 0, 2001, false).unwrap();
    streams.read(id(4), &mut output, 2001).unwrap();
    assert!(streams.has_credit_to_send());
    let limits: Vec<_> = streams.stream_limits_to_send().collect();
    assert_eq!(limits, [(id(CLIENT_BIDI), None), (id(4), Some(6001))]);
    // 6,102 of 10,000 bytes read: the connection's window too.
    assert_eq!(streams.data_limit_to_send(), Some(16_102));
    streams.on_credit_sent(true, 2);
    assert_eq!(streams.stream_limits_to_send().count(), 0);
    assert!(!streams.has_credit_to_send());
}

#[test]
fn the_peer_opens_streams_up_to_its_limit_and_each_before_the_one_it_names() {
    let mut streams = streams();
    receive(&mut streams, 4, 0, 1, false).unwrap();
    assert_eq!(streams.peer.streams[0].len(), 2);
    let mut output = BufferList::new();
    assert_eq!(
        streams.read(id(0), &mut output, 1),
        Ok(Read {
            size: 0,
            fin: false
        })
    );
    assert_eq!(
        receive(&mut streams, 8, 0, 1, false),
        Err(Refused::Close(TransportErrorCode::STREAM_LIMIT_ERROR))
    );
    assert_eq!(
        receive(&mut streams, 10, 0, 1, false),
        Err(Refused::Close(TransportErrorCode::STREAM_LIMIT_ERROR))
    );
    // This endpoint opens none.
    assert_eq!(
        receive(&mut streams, SERVER_BIDI, 0, 1, false),
        Err(Refused::Close(TransportErrorCode::STREAM_STATE_ERROR))
    );
    assert_eq!(
        streams.read(id(SERVER_BIDI), &mut output, 1),
        Err(ReadError::Unknown)
    );
    assert_eq!(
        streams.read(id(CLIENT_UNI), &mut output, 1),
        Err(ReadError::Unknown)
    );
    assert_eq!(
        streams.read(id(1 << 61), &mut output, 1),
        Err(ReadError::Unknown)
    );
}

#[test]
fn frames_for_a_sending_half_open_the_peers_bidirectional_streams() {
    let mut streams = streams();
    assert_eq!(streams.receive_for_sending(id(4)), Ok(()));
    assert_eq!(streams.peer.streams[0].len(), 2);
    assert_eq!(
        streams.receive_for_sending(id(CLIENT_UNI)),
        Err(TransportErrorCode::STREAM_STATE_ERROR)
    );
    assert_eq!(
        streams.receive_for_sending(id(SERVER_BIDI)),
        Err(TransportErrorCode::STREAM_STATE_ERROR)
    );
    assert_eq!(
        streams.receive_for_sending(id(8)),
        Err(TransportErrorCode::STREAM_LIMIT_ERROR)
    );
    assert_eq!(streams.receive_data_blocked(id(CLIENT_UNI)), Ok(()));
    assert_eq!(streams.peer.streams[1].len(), 1);
    assert_eq!(
        streams.receive_data_blocked(id(3)),
        Err(TransportErrorCode::STREAM_STATE_ERROR)
    );
    assert_eq!(streams.readable(), None);
}

#[test]
fn a_reset_drops_the_unread_data_and_gives_its_window_back() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 0, 1000, false).unwrap();
    receive(&mut streams, CLIENT_BIDI, 2000, 1000, false).unwrap();
    assert_eq!(streams.piece_count, 1);
    let mut output = BufferList::new();
    streams.read(id(CLIENT_BIDI), &mut output, 400).unwrap();
    streams.readable();
    streams.receive_reset(id(CLIENT_BIDI), 9, 4000).unwrap();
    assert_eq!(streams.piece_count, 0);
    assert_eq!(streams.readable(), Some(id(CLIENT_BIDI)));
    assert_eq!(
        streams.read(id(CLIENT_BIDI), &mut output, 1),
        Err(ReadError::Reset(9))
    );
    // 400 read and 3,600 dropped: 4,000 of the 10,000 counted as read, so the connection's window is not yet given back.
    assert_eq!(streams.read_size, 4000);
    assert_eq!(streams.data_limit_to_send(), None);
    // What follows changes nothing, within the final size: neither data in order nor data beyond it.
    receive(&mut streams, CLIENT_BIDI, 1000, 100, false).unwrap();
    receive(&mut streams, CLIENT_BIDI, 3000, 1000, true).unwrap();
    assert_eq!(streams.piece_count, 0);
    streams.receive_reset(id(CLIENT_BIDI), 10, 4000).unwrap();
    assert_eq!(streams.readable(), None);
    assert_eq!(
        streams.read(id(CLIENT_BIDI), &mut output, 1),
        Err(ReadError::Reset(9))
    );
    // Resets of unread data count it read: 500 more leave half; 1,000 more, less.
    streams.receive_reset(id(CLIENT_UNI), 0, 500).unwrap();
    assert_eq!(streams.data_limit_to_send(), None);
    streams.receive_reset(id(6), 0, 1000).unwrap();
    assert_eq!(streams.data_limit_to_send(), Some(15_500));
}

#[test]
fn a_reset_of_a_stream_read_to_its_end_changes_nothing() {
    let mut streams = streams();
    receive(&mut streams, CLIENT_BIDI, 0, 10, true).unwrap();
    read_all(&mut streams, CLIENT_BIDI, 0);
    streams.readable();
    streams.receive_reset(id(CLIENT_BIDI), 1, 10).unwrap();
    assert_eq!(streams.readable(), None);
    assert_eq!(
        read_all(&mut streams, CLIENT_BIDI, 10).1,
        Read { size: 0, fin: true }
    );
    // One whose every byte arrived but was not read is reset, even with none.
    receive(&mut streams, CLIENT_UNI, 0, 0, true).unwrap();
    streams.receive_reset(id(CLIENT_UNI), 2, 0).unwrap();
    let mut output = BufferList::new();
    assert_eq!(
        streams.read(id(CLIENT_UNI), &mut output, 1),
        Err(ReadError::Reset(2))
    );
}

/// Streams that keep 256 pieces out of order, and one more for every 512 bytes of a window of 100,000.
fn few_pieces() -> Streams {
    Streams::new(
        Role::Client,
        &TransportParameters {
            initial_max_data: 100_000,
            initial_max_stream_data_bidi_local: 100_000,
            initial_max_stream_data_bidi_remote: 100_000,
            initial_max_streams_bidi: 1,
            ..TransportParameters::default()
        },
    )
}

#[test]
fn data_that_would_need_more_pieces_than_kept_is_dropped() {
    let mut streams = few_pieces();
    assert_eq!(streams.piece_count_limit, 256 + 100_000 / 512);
    let limit = streams.piece_count_limit as u64;
    for index in 0..limit {
        receive(&mut streams, SERVER_BIDI, 2 + 2 * index, 1, false).unwrap();
    }
    assert_eq!(
        receive(&mut streams, SERVER_BIDI, 2 + 2 * limit, 1, false),
        Err(Refused::Drop)
    );
    // A frame over the first two gaps adds one piece, the most it may, and leaves the second.
    streams.piece_count -= 1;
    assert_eq!(
        receive(&mut streams, SERVER_BIDI, 3, 3, false),
        Err(Refused::Drop)
    );
    assert_eq!(streams.piece_count, streams.piece_count_limit);
    // Data in order needs no piece, and takes those it reaches with it.
    receive(&mut streams, SERVER_BIDI, 0, 2, false).unwrap();
    assert_eq!(streams.piece_count, streams.piece_count_limit - 3);
    assert_eq!(read_all(&mut streams, SERVER_BIDI, 0).1.size, 5);
}
