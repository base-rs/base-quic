// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! QUIC frames ([RFC 9000 §19](https://www.rfc-editor.org/rfc/rfc9000.html#section-19), and DATAGRAM from [RFC 9221 §4](https://www.rfc-editor.org/rfc/rfc9221.html#section-4)), read from a decrypted payload without copying, and written into a packet's room.
//!
//! Parsing checks everything a frame alone can show, such as ACK ranges that would fall below zero, so that the connection sees only frames whose fields are consistent; what depends on connection state, such as stream limits, is the connection's.

use crate::TransportErrorCode;
use base_quic_wire::{ConnectionId, VarInt};
use core::{fmt, ops::RangeInclusive};

/// The size of a stateless reset token, in bytes ([RFC 9000 §10.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3)).
pub const RESET_TOKEN_SIZE: usize = 16;

/// The most ranges [`AckFrame::encode`] writes, including the first; a receiver acknowledging more often needs no more ([RFC 9000 §13.2.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.3)).
pub const ACK_RANGE_COUNT_LIMIT: usize = 64;

/// The size of a PATH_CHALLENGE or PATH_RESPONSE frame's data, in bytes.
pub const PATH_DATA_SIZE: usize = 8;

/// The largest value of a variable-length integer, and of a stream offset plus length.
const VALUE_LIMIT: u64 = (1 << 62) - 1;

/// The largest stream count MAX_STREAMS and STREAMS_BLOCKED may state, which keeps every stream identifier below 2^62.
const STREAM_COUNT_LIMIT: u64 = 1 << 60;

const PADDING: u64 = 0x00;
const PING: u64 = 0x01;
const ACK: u64 = 0x02;
const ACK_ECN: u64 = 0x03;
const RESET_STREAM: u64 = 0x04;
const STOP_SENDING: u64 = 0x05;
const CRYPTO: u64 = 0x06;
const NEW_TOKEN: u64 = 0x07;
const STREAM: u64 = 0x08;
const STREAM_OFFSET: u64 = 0x04;
const STREAM_LENGTH: u64 = 0x02;
const STREAM_FIN: u64 = 0x01;
const MAX_DATA: u64 = 0x10;
const MAX_STREAM_DATA: u64 = 0x11;
const MAX_STREAMS_BIDIRECTIONAL: u64 = 0x12;
const MAX_STREAMS_UNIDIRECTIONAL: u64 = 0x13;
const DATA_BLOCKED: u64 = 0x14;
const STREAM_DATA_BLOCKED: u64 = 0x15;
const STREAMS_BLOCKED_BIDIRECTIONAL: u64 = 0x16;
const STREAMS_BLOCKED_UNIDIRECTIONAL: u64 = 0x17;
const NEW_CONNECTION_ID: u64 = 0x18;
const RETIRE_CONNECTION_ID: u64 = 0x19;
const PATH_CHALLENGE: u64 = 0x1a;
const PATH_RESPONSE: u64 = 0x1b;
const CONNECTION_CLOSE: u64 = 0x1c;
const CONNECTION_CLOSE_APPLICATION: u64 = 0x1d;
const HANDSHAKE_DONE: u64 = 0x1e;
const DATAGRAM: u64 = 0x30;
const DATAGRAM_LENGTH: u64 = 0x01;
/// DATAGRAM with its Length field.
const DATAGRAM_WITH_LENGTH: u64 = DATAGRAM | DATAGRAM_LENGTH;

/// The kinds of packet a frame may be sent in, which [`Frame::is_allowed_in`] checks ([RFC 9000 §12.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4)).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PacketKind {
    /// An Initial packet.
    Initial,
    /// A 0-RTT packet.
    ZeroRtt,
    /// A Handshake packet.
    Handshake,
    /// A 1-RTT packet, with a short header.
    OneRtt,
}

/// A frame, borrowing its variable-size fields from the payload it was read from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Frame<'a> {
    /// A run of PADDING frames, each one zero byte.
    Padding {
        /// The run's size, in bytes.
        size: usize,
    },
    /// PING.
    Ping,
    /// ACK, with or without ECN counts.
    Ack(AckFrame<'a>),
    /// RESET_STREAM.
    ResetStream {
        /// The stream.
        stream_id: u64,
        /// The application's error code.
        error_code: u64,
        /// The stream's final size, in bytes.
        final_size: u64,
    },
    /// STOP_SENDING.
    StopSending {
        /// The stream.
        stream_id: u64,
        /// The application's error code.
        error_code: u64,
    },
    /// CRYPTO.
    Crypto {
        /// The offset of `data` in the packet number space's handshake stream.
        offset: u64,
        /// The handshake data.
        data: &'a [u8],
    },
    /// NEW_TOKEN.
    NewToken {
        /// The token, never empty.
        token: &'a [u8],
    },
    /// STREAM.
    Stream(StreamFrame<'a>),
    /// MAX_DATA.
    MaxData {
        /// The connection's data limit, in bytes.
        maximum: u64,
    },
    /// MAX_STREAM_DATA.
    MaxStreamData {
        /// The stream.
        stream_id: u64,
        /// The stream's data limit, in bytes.
        maximum: u64,
    },
    /// MAX_STREAMS.
    MaxStreams {
        /// Whether the limit is for bidirectional streams, or unidirectional ones.
        bidirectional: bool,
        /// The cumulative count of streams the peer may open, at most 2^60.
        maximum: u64,
    },
    /// DATA_BLOCKED.
    DataBlocked {
        /// The connection's data limit at which the sender was blocked, in bytes.
        limit: u64,
    },
    /// STREAM_DATA_BLOCKED.
    StreamDataBlocked {
        /// The stream.
        stream_id: u64,
        /// The stream's data limit at which the sender was blocked, in bytes.
        limit: u64,
    },
    /// STREAMS_BLOCKED.
    StreamsBlocked {
        /// Whether the limit is for bidirectional streams, or unidirectional ones.
        bidirectional: bool,
        /// The stream count limit at which the sender was blocked, at most 2^60.
        limit: u64,
    },
    /// NEW_CONNECTION_ID.
    NewConnectionId {
        /// The identifier's sequence number.
        sequence: u64,
        /// The sequence number below which the receiver retires identifiers, at most `sequence`.
        retire_prior_to: u64,
        /// The identifier, of 1 to 20 bytes.
        connection_id: &'a [u8],
        /// The identifier's stateless reset token.
        reset_token: &'a [u8; RESET_TOKEN_SIZE],
    },
    /// RETIRE_CONNECTION_ID.
    RetireConnectionId {
        /// The sequence number of the identifier retired.
        sequence: u64,
    },
    /// PATH_CHALLENGE.
    PathChallenge {
        /// The data the response echoes.
        data: [u8; PATH_DATA_SIZE],
    },
    /// PATH_RESPONSE.
    PathResponse {
        /// The challenge's data.
        data: [u8; PATH_DATA_SIZE],
    },
    /// CONNECTION_CLOSE.
    ConnectionClose(ConnectionClose<'a>),
    /// HANDSHAKE_DONE.
    HandshakeDone,
    /// DATAGRAM ([RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html)).
    Datagram {
        /// The application's datagram.
        data: &'a [u8],
    },
}

/// An ACK frame, whose ranges are read as they are iterated, having been checked when it was parsed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckFrame<'a> {
    /// The largest packet number acknowledged, which the ranges below are read against, and so private.
    largest: u64,
    /// The acknowledgment delay, in the sender's units of `2^ack_delay_exponent` microseconds.
    delay: u64,
    /// The ECN counts, which only frames of type 0x03 carry.
    ecn: Option<EcnCounts>,
    /// The size of the first range, below `largest`.
    first_range: u64,
    /// The count of ranges after the first.
    range_count: usize,
    /// The encoded gaps and ranges after the first.
    ranges: &'a [u8],
}

/// The ECN counts of an ACK frame ([RFC 9000 §19.3.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.3.2)).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct EcnCounts {
    /// Packets received with the ECT(0) codepoint.
    pub ect0: u64,
    /// Packets received with the ECT(1) codepoint.
    pub ect1: u64,
    /// Packets received with the ECN-CE codepoint.
    pub ce: u64,
}

/// A STREAM frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamFrame<'a> {
    /// The stream.
    pub stream_id: u64,
    /// The offset of `data` in the stream.
    pub offset: u64,
    /// The stream's data.
    pub data: &'a [u8],
    /// Whether `data` ends the stream.
    pub fin: bool,
}

/// A CONNECTION_CLOSE frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionClose<'a> {
    /// The error code: a [`TransportErrorCode`] for a transport close, otherwise the application's.
    pub error_code: u64,
    /// For a transport close, of type 0x1c, the type of the frame that caused it, 0 if none or unknown; `None` for an application close, of type 0x1d.
    pub frame_type: Option<u64>,
    /// A reason for people, which should be UTF-8 but is not checked.
    pub reason: &'a [u8],
}

/// The header of a STREAM frame, which a sender writes before copying the data into the packet after it, from wherever the stream keeps it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamHeader {
    /// The stream.
    pub stream_id: u64,
    /// The offset of the data in the stream; 0 is written by omitting the field.
    pub offset: u64,
    /// The size of the data, in bytes, or `None` for data that runs to the end of the packet, as the last frame's may.
    pub size: Option<usize>,
    /// Whether the data ends the stream.
    pub fin: bool,
}

impl StreamHeader {
    /// The header's size, in bytes.
    pub fn encoded_size(&self) -> usize {
        let mut size = 1 + integer_size(self.stream_id);
        if self.offset != 0 {
            size += integer_size(self.offset);
        }
        if let Some(data_size) = self.size {
            size += integer_size(data_size as u64);
        }
        size
    }

    /// Writes the header at the start of `output`, returning its size, or `None` if it does not fit, a value exceeds 2^62 − 1, or the data would end past 2^62 − 1 in the stream, where `size` is `None`, by `offset` alone. On `None`, part of the header may have been written.
    pub fn encode(&self, output: &mut [u8]) -> Option<usize> {
        let length = self.size.map(|size| size as u64);
        if self.offset.checked_add(length.unwrap_or(0))? > VALUE_LIMIT {
            return None;
        }
        let mut frame_type = STREAM;
        if self.offset != 0 {
            frame_type |= STREAM_OFFSET;
        }
        if length.is_some() {
            frame_type |= STREAM_LENGTH;
        }
        if self.fin {
            frame_type |= STREAM_FIN;
        }
        let mut writer = Writer::new(output);
        writer.integer(frame_type)?;
        writer.integer(self.stream_id)?;
        if self.offset != 0 {
            writer.integer(self.offset)?;
        }
        if let Some(length) = length {
            writer.integer(length)?;
        }
        Some(writer.at)
    }
}

impl<'a> AckFrame<'a> {
    /// The largest packet number acknowledged.
    #[inline]
    pub fn largest(&self) -> u64 {
        self.largest
    }

    /// The acknowledgment delay, in the sender's units of `2^ack_delay_exponent` microseconds.
    #[inline]
    pub fn delay(&self) -> u64 {
        self.delay
    }

    /// The ECN counts, which only frames of type 0x03 carry.
    #[inline]
    pub fn ecn(&self) -> Option<EcnCounts> {
        self.ecn
    }

    /// The acknowledged ranges of packet numbers, from the largest down.
    pub fn ranges(&self) -> AckRanges<'a> {
        AckRanges {
            first: Some(self.largest - self.first_range..=self.largest),
            smallest: self.largest - self.first_range,
            remaining: self.range_count,
            input: self.ranges,
        }
    }

    /// The smallest packet number acknowledged.
    pub fn smallest(&self) -> u64 {
        self.ranges()
            .last()
            .map_or(self.largest - self.first_range, |range| *range.start())
    }

    /// Writes an ACK frame for `ranges`, which go from the largest packet number down, each below the last with a gap of at least one, at the start of `output`. At most [`ACK_RANGE_COUNT_LIMIT`] ranges are written, and fewer if the rest do not fit; the oldest are left out, as a receiver may.
    ///
    /// Returns the frame's size and the count of ranges written, or `None` if `ranges` is empty, not even the first range fits, a value exceeds 2^62 − 1, or a range reached is empty, overlaps the one before it or touches it. On `None`, part of the frame may have been written.
    pub fn encode(
        output: &mut [u8],
        delay: u64,
        ranges: impl IntoIterator<Item = RangeInclusive<u64>>,
        ecn: Option<EcnCounts>,
    ) -> Option<AckEncoding> {
        let mut ranges = ranges.into_iter();
        let first = ranges.next()?;
        if first.start() > first.end() {
            return None;
        }
        let ecn_size = ecn.map_or(0, |ecn| {
            integer_size(ecn.ect0) + integer_size(ecn.ect1) + integer_size(ecn.ce)
        });
        let mut writer = Writer::new(output);
        writer.integer(if ecn.is_some() { ACK_ECN } else { ACK })?;
        writer.integer(*first.end())?;
        writer.integer(delay)?;
        // The count, below 64, takes one byte, filled in once the ranges that fit are known.
        let count_at = writer.at;
        writer.bytes(&[0])?;
        writer.integer(first.end() - first.start())?;
        let mut count = 0;
        let mut smallest = *first.start();
        for range in ranges.take(ACK_RANGE_COUNT_LIMIT - 1) {
            let (gap, length) = gap_and_length(smallest, &range)?;
            let mark = writer.at;
            if writer
                .integer(gap)
                .and_then(|()| writer.integer(length))
                .is_none()
                || writer.output.len() - writer.at < ecn_size
            {
                writer.at = mark;
                break;
            }
            count += 1;
            smallest = *range.start();
        }
        writer.output[count_at] = count as u8;
        if let Some(ecn) = ecn {
            writer.integer(ecn.ect0)?;
            writer.integer(ecn.ect1)?;
            writer.integer(ecn.ce)?;
        }
        Some(AckEncoding {
            size: writer.at,
            range_count: 1 + count,
        })
    }
}

/// The Gap and ACK Range Length fields for `range` below a range whose smallest packet number is `smallest`, or `None` if `range` is empty or not below with a gap.
fn gap_and_length(smallest: u64, range: &RangeInclusive<u64>) -> Option<(u64, u64)> {
    if range.start() > range.end() {
        return None;
    }
    let gap = smallest.checked_sub(*range.end())?.checked_sub(2)?;
    Some((gap, range.end() - range.start()))
}

/// What [`AckFrame::encode`] wrote.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckEncoding {
    /// The frame's size, in bytes.
    pub size: usize,
    /// The count of ranges written, including the first.
    pub range_count: usize,
}

/// The ranges of an [`AckFrame`], from the largest packet number down.
#[derive(Clone, Debug)]
pub struct AckRanges<'a> {
    first: Option<RangeInclusive<u64>>,
    smallest: u64,
    remaining: usize,
    input: &'a [u8],
}

impl AckRanges<'_> {
    fn integer(&mut self) -> u64 {
        let (value, size) = VarInt::decode(self.input)
            .expect("the ranges were read in full when the frame was parsed");
        self.input = &self.input[size..];
        value.value()
    }
}

impl Iterator for AckRanges<'_> {
    type Item = RangeInclusive<u64>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(first) = self.first.take() {
            return Some(first);
        }
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let gap = self.integer();
        let length = self.integer();
        // Parsing checked that neither falls below zero.
        let largest = self.smallest - gap - 2;
        self.smallest = largest - length;
        Some(self.smallest..=largest)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let size = self.remaining + usize::from(self.first.is_some());
        (size, Some(size))
    }
}

impl ExactSizeIterator for AckRanges<'_> {}

impl<'a> Frame<'a> {
    /// Reads the frame at the start of `input`, returning it and its size. A run of PADDING is read as one frame.
    ///
    /// # Errors
    ///
    /// [`FrameError`], with the frame's type where it could be read, if the frame is of an unknown type, its type is not encoded in the fewest bytes, or it is truncated or its fields are inconsistent.
    pub fn parse(input: &'a [u8]) -> Result<(Self, usize), FrameError> {
        let Some((frame_type, type_size)) = VarInt::decode(input) else {
            return Err(FrameError {
                frame_type: 0,
                kind: FrameErrorKind::Malformed,
            });
        };
        let frame_type = frame_type.value();
        let error = |kind| FrameError { frame_type, kind };
        if type_size != integer_size(frame_type) {
            return Err(error(FrameErrorKind::NonMinimalType));
        }
        let mut reader = Reader {
            input: &input[type_size..],
        };
        let frame = Self::parse_fields(frame_type, &mut reader).map_err(error)?;
        Ok((frame, input.len() - reader.input.len()))
    }

    fn parse_fields(frame_type: u64, reader: &mut Reader<'a>) -> Result<Self, FrameErrorKind> {
        let frame = match frame_type {
            PADDING => {
                let size = reader
                    .input
                    .iter()
                    .position(|&byte| byte != 0)
                    .unwrap_or(reader.input.len());
                reader.input = &reader.input[size..];
                Frame::Padding { size: 1 + size }
            }
            PING => Frame::Ping,
            ACK | ACK_ECN => Frame::Ack(Self::parse_ack(frame_type == ACK_ECN, reader)?),
            RESET_STREAM => Frame::ResetStream {
                stream_id: reader.integer()?,
                error_code: reader.integer()?,
                final_size: reader.integer()?,
            },
            STOP_SENDING => Frame::StopSending {
                stream_id: reader.integer()?,
                error_code: reader.integer()?,
            },
            CRYPTO => {
                let offset = reader.integer()?;
                let size = reader.integer()?;
                if offset + size > VALUE_LIMIT {
                    return Err(FrameErrorKind::Malformed);
                }
                Frame::Crypto {
                    offset,
                    data: reader.bytes(size)?,
                }
            }
            NEW_TOKEN => {
                let size = reader.integer()?;
                if size == 0 {
                    return Err(FrameErrorKind::Malformed);
                }
                Frame::NewToken {
                    token: reader.bytes(size)?,
                }
            }
            0x08..=0x0f => {
                let stream_id = reader.integer()?;
                let offset = if frame_type & STREAM_OFFSET != 0 {
                    reader.integer()?
                } else {
                    0
                };
                let data = if frame_type & STREAM_LENGTH != 0 {
                    let size = reader.integer()?;
                    reader.bytes(size)?
                } else {
                    reader.rest()
                };
                if offset + data.len() as u64 > VALUE_LIMIT {
                    return Err(FrameErrorKind::Malformed);
                }
                Frame::Stream(StreamFrame {
                    stream_id,
                    offset,
                    data,
                    fin: frame_type & STREAM_FIN != 0,
                })
            }
            MAX_DATA => Frame::MaxData {
                maximum: reader.integer()?,
            },
            MAX_STREAM_DATA => Frame::MaxStreamData {
                stream_id: reader.integer()?,
                maximum: reader.integer()?,
            },
            MAX_STREAMS_BIDIRECTIONAL | MAX_STREAMS_UNIDIRECTIONAL => Frame::MaxStreams {
                bidirectional: frame_type == MAX_STREAMS_BIDIRECTIONAL,
                maximum: reader.stream_count()?,
            },
            DATA_BLOCKED => Frame::DataBlocked {
                limit: reader.integer()?,
            },
            STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
                stream_id: reader.integer()?,
                limit: reader.integer()?,
            },
            STREAMS_BLOCKED_BIDIRECTIONAL | STREAMS_BLOCKED_UNIDIRECTIONAL => {
                Frame::StreamsBlocked {
                    bidirectional: frame_type == STREAMS_BLOCKED_BIDIRECTIONAL,
                    limit: reader.stream_count()?,
                }
            }
            NEW_CONNECTION_ID => {
                let sequence = reader.integer()?;
                let retire_prior_to = reader.integer()?;
                let size = reader.array::<1>()?[0];
                if retire_prior_to > sequence
                    || size == 0
                    || usize::from(size) > ConnectionId::SIZE_LIMIT
                {
                    return Err(FrameErrorKind::Malformed);
                }
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    connection_id: reader.bytes(u64::from(size))?,
                    reset_token: reader.array()?,
                }
            }
            RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
                sequence: reader.integer()?,
            },
            PATH_CHALLENGE => Frame::PathChallenge {
                data: *reader.array()?,
            },
            PATH_RESPONSE => Frame::PathResponse {
                data: *reader.array()?,
            },
            CONNECTION_CLOSE | CONNECTION_CLOSE_APPLICATION => {
                let error_code = reader.integer()?;
                let frame_type = if frame_type == CONNECTION_CLOSE {
                    Some(reader.integer()?)
                } else {
                    None
                };
                let size = reader.integer()?;
                Frame::ConnectionClose(ConnectionClose {
                    error_code,
                    frame_type,
                    reason: reader.bytes(size)?,
                })
            }
            HANDSHAKE_DONE => Frame::HandshakeDone,
            DATAGRAM => Frame::Datagram {
                data: reader.rest(),
            },
            DATAGRAM_WITH_LENGTH => {
                let size = reader.integer()?;
                Frame::Datagram {
                    data: reader.bytes(size)?,
                }
            }
            _ => return Err(FrameErrorKind::UnknownType),
        };
        Ok(frame)
    }

    fn parse_ack(ecn: bool, reader: &mut Reader<'a>) -> Result<AckFrame<'a>, FrameErrorKind> {
        let largest = reader.integer()?;
        let delay = reader.integer()?;
        let range_count = reader.integer()?;
        let first_range = reader.integer()?;
        let mut smallest = largest
            .checked_sub(first_range)
            .ok_or(FrameErrorKind::Malformed)?;
        let ranges = reader.input;
        // Each range takes at least two bytes, so the loop ends at the input's end whatever the count, and the count fits a `usize`.
        let mut count = 0usize;
        while (count as u64) < range_count {
            let gap = reader.integer()?;
            let length = reader.integer()?;
            let largest = smallest
                .checked_sub(gap + 2)
                .ok_or(FrameErrorKind::Malformed)?;
            smallest = largest
                .checked_sub(length)
                .ok_or(FrameErrorKind::Malformed)?;
            count += 1;
        }
        let ranges = &ranges[..ranges.len() - reader.input.len()];
        let ecn = if ecn {
            Some(EcnCounts {
                ect0: reader.integer()?,
                ect1: reader.integer()?,
                ce: reader.integer()?,
            })
        } else {
            None
        };
        Ok(AckFrame {
            largest,
            delay,
            ecn,
            first_range,
            range_count: count,
            ranges,
        })
    }

    /// The frame's type, as it is written; for a STREAM frame, with a length.
    pub fn frame_type(&self) -> u64 {
        match self {
            Frame::Padding { .. } => PADDING,
            Frame::Ping => PING,
            Frame::Ack(ack) => {
                if ack.ecn.is_some() {
                    ACK_ECN
                } else {
                    ACK
                }
            }
            Frame::ResetStream { .. } => RESET_STREAM,
            Frame::StopSending { .. } => STOP_SENDING,
            Frame::Crypto { .. } => CRYPTO,
            Frame::NewToken { .. } => NEW_TOKEN,
            Frame::Stream(stream) => {
                let mut frame_type = STREAM | STREAM_LENGTH;
                if stream.offset != 0 {
                    frame_type |= STREAM_OFFSET;
                }
                if stream.fin {
                    frame_type |= STREAM_FIN;
                }
                frame_type
            }
            Frame::MaxData { .. } => MAX_DATA,
            Frame::MaxStreamData { .. } => MAX_STREAM_DATA,
            Frame::MaxStreams { bidirectional, .. } => {
                if *bidirectional {
                    MAX_STREAMS_BIDIRECTIONAL
                } else {
                    MAX_STREAMS_UNIDIRECTIONAL
                }
            }
            Frame::DataBlocked { .. } => DATA_BLOCKED,
            Frame::StreamDataBlocked { .. } => STREAM_DATA_BLOCKED,
            Frame::StreamsBlocked { bidirectional, .. } => {
                if *bidirectional {
                    STREAMS_BLOCKED_BIDIRECTIONAL
                } else {
                    STREAMS_BLOCKED_UNIDIRECTIONAL
                }
            }
            Frame::NewConnectionId { .. } => NEW_CONNECTION_ID,
            Frame::RetireConnectionId { .. } => RETIRE_CONNECTION_ID,
            Frame::PathChallenge { .. } => PATH_CHALLENGE,
            Frame::PathResponse { .. } => PATH_RESPONSE,
            Frame::ConnectionClose(close) => {
                if close.frame_type.is_some() {
                    CONNECTION_CLOSE
                } else {
                    CONNECTION_CLOSE_APPLICATION
                }
            }
            Frame::HandshakeDone => HANDSHAKE_DONE,
            Frame::Datagram { .. } => DATAGRAM_WITH_LENGTH,
        }
    }

    /// Whether the frame may be sent in a packet of `kind` ([RFC 9000 §12.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4), [RFC 9221 §4](https://www.rfc-editor.org/rfc/rfc9221.html#section-4)); a receiver treats any other as a `PROTOCOL_VIOLATION`.
    pub fn is_allowed_in(&self, kind: PacketKind) -> bool {
        use PacketKind::{Handshake, Initial, OneRtt, ZeroRtt};
        match self {
            Frame::Padding { .. } | Frame::Ping => true,
            Frame::ConnectionClose(close) => {
                close.frame_type.is_some() || matches!(kind, ZeroRtt | OneRtt)
            }
            Frame::Ack(_) | Frame::Crypto { .. } => matches!(kind, Initial | Handshake | OneRtt),
            Frame::NewToken { .. } | Frame::PathResponse { .. } | Frame::HandshakeDone => {
                kind == OneRtt
            }
            _ => matches!(kind, ZeroRtt | OneRtt),
        }
    }

    /// Whether receiving the frame calls for an acknowledgment: every frame but ACK, PADDING and CONNECTION_CLOSE ([RFC 9002 §2](https://www.rfc-editor.org/rfc/rfc9002.html#section-2)).
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Ack(_) | Frame::Padding { .. } | Frame::ConnectionClose(_)
        )
    }

    /// The frame's size when written, in bytes, assuming [`encode`](Self::encode) would write it.
    pub fn encoded_size(&self) -> usize {
        let mut size = Sizer(0);
        self.write(&mut size);
        size.0
    }

    /// Writes the frame at the start of `output`, returning its size, or `None` if it does not fit or breaks a rule that [`parse`](Self::parse) checks, so that what is written always reads back: a value exceeding 2^62 − 1, PADDING of no bytes, an empty token, a stream count above 2^60, CRYPTO or STREAM data ending past 2^62 − 1, or a NEW_CONNECTION_ID whose identifier is empty or longer than 20 bytes or whose Retire Prior To exceeds its sequence number. A STREAM or DATAGRAM frame is written with its length; [`StreamHeader`] writes one without. On `None`, part of the frame may have been written.
    pub fn encode(&self, output: &mut [u8]) -> Option<usize> {
        let mut writer = Writer::new(output);
        self.write(&mut writer)?;
        Some(writer.at)
    }

    fn write(&self, sink: &mut impl Sink) -> Option<()> {
        match self {
            Frame::Padding { size: 0 } => return None,
            Frame::Padding { size } => return sink.zeros(*size),
            Frame::Ack(ack) => {
                sink.integer(self.frame_type())?;
                sink.integer(ack.largest)?;
                sink.integer(ack.delay)?;
                sink.integer(ack.range_count as u64)?;
                sink.integer(ack.first_range)?;
                sink.bytes(ack.ranges)?;
                if let Some(ecn) = ack.ecn {
                    sink.integer(ecn.ect0)?;
                    sink.integer(ecn.ect1)?;
                    sink.integer(ecn.ce)?;
                }
                return Some(());
            }
            _ => sink.integer(self.frame_type())?,
        }
        match *self {
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                sink.integer(stream_id)?;
                sink.integer(error_code)?;
                sink.integer(final_size)?;
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                sink.integer(stream_id)?;
                sink.integer(error_code)?;
            }
            Frame::Crypto { offset, data } => {
                if offset.checked_add(data.len() as u64)? > VALUE_LIMIT {
                    return None;
                }
                sink.integer(offset)?;
                sink.prefixed(data)?;
            }
            Frame::NewToken { token: [] } => return None,
            Frame::NewToken { token } => sink.prefixed(token)?,
            Frame::Stream(stream) => {
                if stream.offset.checked_add(stream.data.len() as u64)? > VALUE_LIMIT {
                    return None;
                }
                sink.integer(stream.stream_id)?;
                if stream.offset != 0 {
                    sink.integer(stream.offset)?;
                }
                sink.prefixed(stream.data)?;
            }
            Frame::MaxData { maximum } => sink.integer(maximum)?,
            Frame::MaxStreamData { stream_id, maximum } => {
                sink.integer(stream_id)?;
                sink.integer(maximum)?;
            }
            Frame::MaxStreams { maximum, .. } => {
                if maximum > STREAM_COUNT_LIMIT {
                    return None;
                }
                sink.integer(maximum)?;
            }
            Frame::DataBlocked { limit } => sink.integer(limit)?,
            Frame::StreamDataBlocked { stream_id, limit } => {
                sink.integer(stream_id)?;
                sink.integer(limit)?;
            }
            Frame::StreamsBlocked { limit, .. } => {
                if limit > STREAM_COUNT_LIMIT {
                    return None;
                }
                sink.integer(limit)?;
            }
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                connection_id,
                reset_token,
            } => {
                if retire_prior_to > sequence
                    || !(1..=ConnectionId::SIZE_LIMIT).contains(&connection_id.len())
                {
                    return None;
                }
                sink.integer(sequence)?;
                sink.integer(retire_prior_to)?;
                sink.bytes(&[connection_id.len() as u8])?;
                sink.bytes(connection_id)?;
                sink.bytes(reset_token)?;
            }
            Frame::RetireConnectionId { sequence } => sink.integer(sequence)?,
            Frame::PathChallenge { data } | Frame::PathResponse { data } => sink.bytes(&data)?,
            Frame::ConnectionClose(close) => {
                sink.integer(close.error_code)?;
                if let Some(frame_type) = close.frame_type {
                    sink.integer(frame_type)?;
                }
                sink.prefixed(close.reason)?;
            }
            Frame::Datagram { data } => sink.prefixed(data)?,
            Frame::Padding { .. } | Frame::Ack(_) | Frame::Ping | Frame::HandshakeDone => {}
        }
        Some(())
    }
}

/// Why a frame could not be read, with the type a CONNECTION_CLOSE frame reports.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FrameError {
    /// The frame's type, or 0 if it could not be read.
    pub frame_type: u64,
    /// What was wrong.
    pub kind: FrameErrorKind,
}

impl FrameError {
    /// The transport error code to close the connection with.
    pub fn code(&self) -> TransportErrorCode {
        match self.kind {
            FrameErrorKind::NonMinimalType => TransportErrorCode::PROTOCOL_VIOLATION,
            FrameErrorKind::Malformed | FrameErrorKind::UnknownType => {
                TransportErrorCode::FRAME_ENCODING_ERROR
            }
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let description = match self.kind {
            FrameErrorKind::Malformed => "malformed frame",
            FrameErrorKind::UnknownType => "unknown frame type",
            FrameErrorKind::NonMinimalType => "frame type not in its shortest encoding",
        };
        write!(formatter, "{description} {:#x}", self.frame_type)
    }
}

impl core::error::Error for FrameError {}

/// What was wrong with a frame.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FrameErrorKind {
    /// The frame is truncated, or its fields are inconsistent: a `FRAME_ENCODING_ERROR`.
    Malformed,
    /// The frame's type is not one this endpoint knows: a `FRAME_ENCODING_ERROR` ([RFC 9000 §12.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4)).
    UnknownType,
    /// The frame's type is not in its shortest encoding, which a receiver may treat as a `PROTOCOL_VIOLATION` ([RFC 9000 §12.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4)).
    NonMinimalType,
}

/// The frames of a decrypted payload, in order, ending after the first error.
#[derive(Clone, Debug)]
pub struct Frames<'a> {
    input: &'a [u8],
}

impl<'a> Frames<'a> {
    /// The frames of `payload`.
    pub fn new(payload: &'a [u8]) -> Self {
        Self { input: payload }
    }

    /// What is left to read: the next frame first, whose type a receiver reads from it to report an error the frame causes, as [`Frame::frame_type`] cannot for frames whose type has bits the frame does not keep.
    #[inline]
    pub fn remaining(&self) -> &'a [u8] {
        self.input
    }
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.input.is_empty() {
            return None;
        }
        match Frame::parse(self.input) {
            Ok((frame, size)) => {
                self.input = &self.input[size..];
                Some(Ok(frame))
            }
            Err(error) => {
                self.input = &[];
                Some(Err(error))
            }
        }
    }
}

/// The size of `value`'s shortest encoding, or 8 for a value too large to encode.
fn integer_size(value: u64) -> usize {
    VarInt::new(value).map_or(VarInt::SIZE_LIMIT, VarInt::size)
}

struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    fn integer(&mut self) -> Result<u64, FrameErrorKind> {
        let (value, size) = VarInt::decode(self.input).ok_or(FrameErrorKind::Malformed)?;
        self.input = &self.input[size..];
        Ok(value.value())
    }

    fn stream_count(&mut self) -> Result<u64, FrameErrorKind> {
        let count = self.integer()?;
        if count > STREAM_COUNT_LIMIT {
            return Err(FrameErrorKind::Malformed);
        }
        Ok(count)
    }

    fn bytes(&mut self, size: u64) -> Result<&'a [u8], FrameErrorKind> {
        // A size from a variable-length integer is below 2^62, and so fits a 64-bit `usize`; on smaller targets, one that does not fit is past the input too.
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size > self.input.len() {
            return Err(FrameErrorKind::Malformed);
        }
        let (bytes, rest) = self.input.split_at(size);
        self.input = rest;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], FrameErrorKind> {
        let (bytes, rest) = self
            .input
            .split_first_chunk()
            .ok_or(FrameErrorKind::Malformed)?;
        self.input = rest;
        Ok(bytes)
    }

    fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.input)
    }
}

/// Where a frame is written, or measured.
trait Sink {
    fn integer(&mut self, value: u64) -> Option<()>;
    fn bytes(&mut self, bytes: &[u8]) -> Option<()>;
    fn zeros(&mut self, size: usize) -> Option<()>;

    /// `bytes`, after their size.
    fn prefixed(&mut self, bytes: &[u8]) -> Option<()> {
        self.integer(bytes.len() as u64)?;
        self.bytes(bytes)
    }
}

struct Sizer(usize);

impl Sink for Sizer {
    fn integer(&mut self, value: u64) -> Option<()> {
        self.0 += integer_size(value);
        Some(())
    }

    fn bytes(&mut self, bytes: &[u8]) -> Option<()> {
        self.0 += bytes.len();
        Some(())
    }

    fn zeros(&mut self, size: usize) -> Option<()> {
        self.0 += size;
        Some(())
    }
}

struct Writer<'o> {
    output: &'o mut [u8],
    at: usize,
}

impl<'o> Writer<'o> {
    fn new(output: &'o mut [u8]) -> Self {
        Self { output, at: 0 }
    }

    fn room(&mut self, size: usize) -> Option<&mut [u8]> {
        let room = self.output[self.at..].get_mut(..size)?;
        self.at += size;
        Some(room)
    }
}

impl Sink for Writer<'_> {
    fn integer(&mut self, value: u64) -> Option<()> {
        let value = VarInt::new(value)?;
        let size = value.encode(&mut self.output[self.at..])?;
        self.at += size;
        Some(())
    }

    fn bytes(&mut self, bytes: &[u8]) -> Option<()> {
        self.room(bytes.len())?.copy_from_slice(bytes);
        Some(())
    }

    fn zeros(&mut self, size: usize) -> Option<()> {
        self.room(size)?.fill(0);
        Some(())
    }
}

#[cfg(test)]
mod tests;
