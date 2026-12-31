// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A connection's streams, through the packets that carry their frames.

use super::*;
use crate::frame::StreamFrame;
use crate::stream::{PIECE_COUNT_LOWER_LIMIT, PIECE_WINDOW_SIZE};

/// A server's parameters giving the client 4 streams of each kind, windows of 4,000 bytes for each and 6,000 for the connection.
fn streaming() -> TransportParameters {
    TransportParameters {
        initial_max_data: 6000,
        initial_max_stream_data_bidi_remote: 4000,
        initial_max_stream_data_uni: 4000,
        initial_max_streams_bidi: 4,
        initial_max_streams_uni: 4,
        ..TransportParameters::default()
    }
}

/// A client and a server of [`streaming`] parameters that completed their handshake, and the time it ended.
fn established_streaming() -> (Peer, Peer, Duration) {
    established_with(&streaming())
}

/// A client and a server of `parameters` that completed their handshake, and the time it ended.
fn established_with(parameters: &TransportParameters) -> (Peer, Peer, Duration) {
    let (connector, acceptor) = providers();
    let (mut client, mut server) = start(
        &connector,
        &acceptor,
        &TransportParameters::default(),
        parameters,
    );
    let (_, time) = exchange(&mut client, &mut server, TIME);
    assert!(server.is_handshake_confirmed());
    (client, server, time)
}

/// The byte at `offset` of every stream in these tests.
fn content(offset: u64) -> u8 {
    (offset % 251) as u8
}

/// A STREAM frame of stream `stream`, of its bytes from `offset`, for `size` bytes, ending it if `fin`.
fn stream_frame(stream: u64, offset: u64, size: usize, fin: bool) -> Vec<u8> {
    let data: Vec<u8> = (offset..offset + size as u64).map(content).collect();
    let frame = Frame::Stream(StreamFrame {
        stream_id: stream,
        offset,
        data: &data,
        fin,
    });
    let mut output = vec![0; frame.encoded_size()];
    let size = frame.encode(&mut output).unwrap();
    output.truncate(size);
    output
}

/// Reads all of `stream`'s data that `peer` has, checking that it starts at `offset`.
fn read_all(peer: &mut Peer, stream: u64, offset: u64) -> Read {
    let mut output = BufferList::new();
    let read = peer
        .read(StreamId::new(stream).unwrap(), &mut output, usize::MAX)
        .unwrap();
    let bytes: Vec<u8> = output.segments().flatten().copied().collect();
    let expected: Vec<u8> = (offset..offset + bytes.len() as u64).map(content).collect();
    assert_eq!(bytes, expected);
    read
}

#[test]
fn a_server_reads_what_the_client_sends_on_the_streams_it_opens() {
    let (mut client, mut server, time) = established_streaming();
    let mut frames = stream_frame(0, 0, 1000, false);
    frames.extend(stream_frame(2, 0, 10, true));
    inject(&mut client, &mut server, Level::OneRtt, &frames, time);
    inject(
        &mut client,
        &mut server,
        Level::OneRtt,
        &stream_frame(0, 1000, 100, true),
        time,
    );
    assert_eq!(server.error(), None);
    let readable: Vec<_> = std::iter::from_fn(|| server.readable()).collect();
    assert_eq!(
        readable,
        [StreamId::new(0).unwrap(), StreamId::new(2).unwrap()]
    );
    assert_eq!(
        read_all(&mut server, 0, 0),
        Read {
            size: 1100,
            fin: true
        }
    );
    assert_eq!(
        read_all(&mut server, 2, 0),
        Read {
            size: 10,
            fin: true
        }
    );
    let mut output = BufferList::new();
    assert_eq!(
        server.read(StreamId::new(1).unwrap(), &mut output, 1),
        Err(ReadError::Unknown)
    );
}

#[test]
fn reading_gives_the_client_more_window_in_the_next_packet() {
    let (mut client, mut server, time) = established_streaming();
    for offset in [0, 1100, 2200] {
        inject(
            &mut client,
            &mut server,
            Level::OneRtt,
            &stream_frame(0, offset, 1100, false),
            time,
        );
    }
    assert!(flush(&mut server, time).len() <= 1);
    read_all(&mut server, 0, 0);
    // 3,300 of 4,000 and of 6,000 bytes read: both windows move on.
    assert!(server.streams.has_credit_to_send());
    let datagrams = flush(&mut server, time);
    assert_eq!(datagrams.len(), 1);
    assert!(!server.streams.has_credit_to_send());
    // The client may now send up to 7,300 bytes on the stream, and 9,300 over the connection.
    inject(
        &mut client,
        &mut server,
        Level::OneRtt,
        &stream_frame(0, 3300, 1100, false),
        time,
    );
    inject(
        &mut client,
        &mut server,
        Level::OneRtt,
        &stream_frame(0, 4400, 1100, false),
        time,
    );
    assert_eq!(server.error(), None);
    assert_eq!(read_all(&mut server, 0, 3300).size, 2200);
}

#[test]
fn a_packet_carrying_a_limit_restarts_the_idle_timer() {
    let (mut client, mut server, time) = established_streaming();
    for (offset, size) in [(0, 1000), (1000, 1001)] {
        inject(
            &mut client,
            &mut server,
            Level::OneRtt,
            &stream_frame(0, offset, size, false),
            time,
        );
    }
    read_all(&mut server, 0, 0);
    // The stream's limit, and no other ack-eliciting frame: 2,001 of the connection's 6,000 bytes are read.
    assert_eq!(server.streams.data_limit_to_send(), None);
    assert_eq!(server.idle_start, time);
    let later = time + Duration::from_millis(10);
    assert_eq!(flush(&mut server, later).len(), 1);
    assert_eq!(server.idle_start, later);
}

#[test]
fn the_limits_queued_go_together_in_the_next_packet() {
    // A connection window of 20,000 bytes, of which every stream of one kind, and two of the other, takes more than half its own: seven limits.
    let (mut client, mut server, time) = established_with(&TransportParameters {
        initial_max_data: 20_000,
        ..streaming()
    });
    for stream in [0, 4, 8, 12, 2, 6] {
        for (offset, size) in [(0, 1000), (1000, 1001)] {
            inject(
                &mut client,
                &mut server,
                Level::OneRtt,
                &stream_frame(stream, offset, size, false),
                time,
            );
            read_all(&mut server, stream, offset);
        }
    }
    assert_eq!(server.error(), None);
    assert_eq!(server.streams.data_limit_to_send(), Some(32_006));
    assert_eq!(server.streams.stream_limits_to_send().count(), 6);
    assert_eq!(flush(&mut server, time).len(), 1);
    assert!(!server.streams.has_credit_to_send());
}

#[test]
fn limits_that_do_not_fit_one_packet_wait_for_the_next() {
    // 300 streams of windows of 64 bytes, each read past half: MAX_STREAM_DATA frames of 5 bytes each, more than a packet holds.
    let (mut client, mut server, time) = established_with(&TransportParameters {
        initial_max_data: 100_000,
        initial_max_stream_data_bidi_remote: 64,
        initial_max_streams_bidi: 300,
        ..TransportParameters::default()
    });
    for streams in (0..300).collect::<Vec<u64>>().chunks(25) {
        let frames: Vec<u8> = streams
            .iter()
            .flat_map(|&sequence| stream_frame(sequence * 4, 0, 33, false))
            .collect();
        inject(&mut client, &mut server, Level::OneRtt, &frames, time);
    }
    assert_eq!(server.error(), None);
    for sequence in 0..300 {
        assert_eq!(read_all(&mut server, sequence * 4, 0).size, 33);
    }
    assert_eq!(server.streams.stream_limits_to_send().count(), 300);
    let datagrams = flush(&mut server, time);
    assert!(datagrams.len() >= 2, "{}", datagrams.len());
    assert!(!server.streams.has_credit_to_send());
}

#[test]
fn a_stream_that_ends_before_its_limit_is_sent_needs_none() {
    let (mut client, mut server, time) = established_streaming();
    for stream in [0, 4] {
        for (offset, size) in [(0, 1000), (1000, 1001)] {
            inject(
                &mut client,
                &mut server,
                Level::OneRtt,
                &stream_frame(stream, offset, size, false),
                time,
            );
        }
        read_all(&mut server, stream, 0);
    }
    inject(
        &mut client,
        &mut server,
        Level::OneRtt,
        &stream_frame(0, 2001, 0, true),
        time,
    );
    assert_eq!(server.error(), None);
    let limits: Vec<_> = server.streams.stream_limits_to_send().collect();
    assert_eq!(
        limits,
        [
            (StreamId::new(0).unwrap(), None),
            (StreamId::new(4).unwrap(), Some(6001))
        ]
    );
    // The packet carries the second, and passes over the first.
    assert_eq!(flush(&mut server, time).len(), 1);
    assert_eq!(server.streams.stream_limits_to_send().count(), 0);
    // One that ends with nothing else to send leaves nothing to send.
    for (offset, size) in [(0, 1000), (1000, 1001)] {
        inject(
            &mut client,
            &mut server,
            Level::OneRtt,
            &stream_frame(8, offset, size, false),
            time,
        );
    }
    read_all(&mut server, 8, 0);
    assert!(server.streams.has_credit_to_send());
    inject(
        &mut client,
        &mut server,
        Level::OneRtt,
        &stream_frame(8, 2001, 0, true),
        time,
    );
    assert!(!server.streams.has_credit_to_send());
}

#[test]
fn stream_frames_the_connection_refuses_close_it_with_their_type() {
    for (frames, error, frame_type) in [
        // Past the stream's window, past its final size, beyond the stream limit, and on a stream the server opens.
        (
            stream_frame(0, 3999, 2, false),
            TransportErrorCode::FLOW_CONTROL_ERROR,
            0x0e,
        ),
        (
            [stream_frame(2, 0, 10, true), stream_frame(2, 5, 10, false)].concat(),
            TransportErrorCode::FINAL_SIZE_ERROR,
            0x0e,
        ),
        (
            stream_frame(16, 0, 1, false),
            TransportErrorCode::STREAM_LIMIT_ERROR,
            0x0a,
        ),
        (
            stream_frame(3, 0, 1, false),
            TransportErrorCode::STREAM_STATE_ERROR,
            0x0a,
        ),
        // RESET_STREAM past the window; STOP_SENDING and MAX_STREAM_DATA for a stream only the client sends on; STREAM_DATA_BLOCKED for one the server would open.
        (
            vec![0x04, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00],
            TransportErrorCode::FLOW_CONTROL_ERROR,
            0x04,
        ),
        (
            vec![0x05, 0x02, 0x00],
            TransportErrorCode::STREAM_STATE_ERROR,
            0x05,
        ),
        (
            vec![0x11, 0x02, 0x00],
            TransportErrorCode::STREAM_STATE_ERROR,
            0x11,
        ),
        (
            vec![0x15, 0x03, 0x00],
            TransportErrorCode::STREAM_STATE_ERROR,
            0x15,
        ),
    ] {
        let (mut client, mut server, time) = established_streaming();
        inject(&mut client, &mut server, Level::OneRtt, &frames, time);
        assert_eq!(
            local_error(&server),
            Some((error, Some(frame_type))),
            "{frames:02x?}"
        );
    }
}

#[test]
fn frames_for_the_clients_streams_are_taken() {
    let (mut client, mut server, time) = established_streaming();
    // RESET_STREAM of stream 0 at 7 bytes with code 9; STOP_SENDING and MAX_STREAM_DATA for stream 4; STREAM_DATA_BLOCKED for stream 2.
    let frames = [
        0x04, 0x00, 0x09, 0x07, 0x05, 0x04, 0x00, 0x11, 0x04, 0x10, 0x15, 0x02, 0x00,
    ];
    inject(&mut client, &mut server, Level::OneRtt, &frames, time);
    assert_eq!(server.error(), None);
    assert_eq!(server.readable(), Some(StreamId::new(0).unwrap()));
    assert_eq!(server.readable(), None);
    let mut output = BufferList::new();
    assert_eq!(
        server.read(StreamId::new(0).unwrap(), &mut output, 1),
        Err(ReadError::Reset(9))
    );
}

#[test]
fn a_packet_whose_data_needs_too_many_pieces_is_dropped_unacknowledged() {
    let (mut client, mut server, time) = established_streaming();
    // 6,000 bytes of window keep 256 + 11 pieces: one-byte frames two bytes apart, after a gap at the start.
    let limit = PIECE_COUNT_LOWER_LIMIT as u64 + 6000 / PIECE_WINDOW_SIZE;
    assert_eq!(limit, 267);
    let frames: Vec<u8> = (0..150)
        .flat_map(|index| stream_frame(0, 2 + 2 * index, 1, false))
        .collect();
    inject(&mut client, &mut server, Level::OneRtt, &frames, time);
    let frames: Vec<u8> = (150..limit + 1)
        .flat_map(|index| stream_frame(0, 2 + 2 * index, 1, false))
        .collect();
    let next = client.spaces[2].next;
    inject(&mut client, &mut server, Level::OneRtt, &frames, time);
    assert_eq!(server.error(), None);
    let received = &server.spaces[2].received;
    assert!(received.is_duplicate(PacketNumber::new(next - 1).unwrap()));
    assert!(!received.is_duplicate(PacketNumber::new(next).unwrap()));
    // Filling the gap at the start takes the pieces in order, and frees them.
    inject(
        &mut client,
        &mut server,
        Level::OneRtt,
        &stream_frame(0, 0, 2, false),
        time,
    );
    assert_eq!(read_all(&mut server, 0, 0).size, 2 + 1);
}

#[test]
fn the_frames_after_one_whose_data_needs_too_many_pieces_are_taken() {
    let (mut client, mut server, time) = established_streaming();
    let limit = PIECE_COUNT_LOWER_LIMIT as u64 + 6000 / PIECE_WINDOW_SIZE;
    for indices in [0..150, 150..limit] {
        let frames: Vec<u8> = indices
            .flat_map(|index| stream_frame(0, 2 + 2 * index, 1, false))
            .collect();
        inject(&mut client, &mut server, Level::OneRtt, &frames, time);
    }
    // A frame that needs one more piece, and then one that fills the gap at the start: the packet is not acknowledged, but the second frame is taken.
    let mut frames = stream_frame(0, 2 + 2 * limit, 1, false);
    frames.extend(stream_frame(0, 0, 2, false));
    let next = client.spaces[2].next;
    let later = time + Duration::from_millis(10);
    inject(&mut client, &mut server, Level::OneRtt, &frames, later);
    assert_eq!(server.error(), None);
    assert!(
        !server.spaces[2]
            .received
            .is_duplicate(PacketNumber::new(next).unwrap())
    );
    assert_eq!(server.idle_start, time);
    assert_eq!(read_all(&mut server, 0, 0).size, 2 + 1);
}

/// The level of each packet in `datagram`, which `receiver` opens, and whether it carries a MAX_DATA or MAX_STREAM_DATA frame; `receiver` processes those before a 1-RTT packet, whose keys may need the handshake data they carry.
fn credit_by_level(receiver: &mut Peer, mut datagram: Vec<u8>) -> Vec<(Level, bool)> {
    let size = datagram.len();
    let mut packets = Vec::new();
    let mut start = 0;
    while start < size {
        let located = receiver.locate(&datagram[start..], size).unwrap();
        let end = start + located.size;
        let Ok(Some(opened)) = receiver.open_packet(&located, &mut datagram[start..end]) else {
            panic!("a packet of the peer's opens");
        };
        let plaintext = &datagram[start + opened.plaintext.0..start + opened.plaintext.1];
        let credit = Frames::new(plaintext).any(|frame| {
            matches!(
                frame.unwrap(),
                Frame::MaxData { .. } | Frame::MaxStreamData { .. }
            )
        });
        packets.push((located.level, credit));
        if located.level != Level::OneRtt {
            let processed = receiver.process_packet(
                located.level,
                located.source.as_ref(),
                &opened,
                plaintext,
                None,
                TIME,
            );
            assert!(processed.is_ok());
        }
        start = end;
    }
    packets
}

#[test]
fn credit_given_before_the_handshake_is_confirmed_goes_in_a_1rtt_packet() {
    let (connector, acceptor) = providers();
    let parameters = TransportParameters {
        initial_max_data: 10_000,
        initial_max_stream_data_uni: 2000,
        initial_max_streams_uni: 1,
        ..TransportParameters::default()
    };
    let (mut client, mut server) = start(
        &connector,
        &acceptor,
        &parameters,
        &TransportParameters::default(),
    );
    for datagram in flush(&mut server, TIME) {
        client.receive(owned(&datagram), TIME);
    }
    assert!(!client.is_handshake_confirmed());
    // Data the server sends before the handshake is confirmed, on the first unidirectional stream it opens, of which the client reads more than half the window: the client still has Handshake keys, and sends its Finished.
    inject(
        &mut server,
        &mut client,
        Level::OneRtt,
        &stream_frame(3, 0, 1100, false),
        TIME,
    );
    assert_eq!(read_all(&mut client, 3, 0).size, 1100);
    assert!(client.streams.has_credit_to_send());
    let packets: Vec<_> = flush(&mut client, TIME)
        .into_iter()
        .flat_map(|datagram| credit_by_level(&mut server, datagram))
        .collect();
    assert!(packets.iter().any(|&(level, _)| level == Level::Handshake));
    assert_eq!(
        packets
            .iter()
            .filter(|&&(_, credit)| credit)
            .map(|&(level, _)| level)
            .collect::<Vec<_>>(),
        [Level::OneRtt]
    );
    assert!(!client.streams.has_credit_to_send());
}
