// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Issuing connection identifiers: routable ones for servers ([QUIC-LB §5.4](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.4), [§8.6](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-8.6)), and random or unroutable ones.

use crate::{ConnectionId, ConnectionIdCodec, RandomSource, ServerId};
use aes::{
    Aes128,
    cipher::{
        Array, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser,
        KeyInit, consts::U16,
    },
};
use core::fmt;

/// The rounds of the permutation that turns a count into a nonce. Four make a Feistel network a strong pseudorandom permutation only asymptotically, and halves here may be as small as 15 bits, so it takes eight, as small-domain format-preserving encryption does (FF3-1 takes eight, FF1 ten), since its output may be seen in clear text.
const PERMUTATION_ROUND_COUNT: u8 = 8;

/// Issues a server's routable identifiers under one configuration, never repeating a nonce.
///
/// The nonces are the successive values of a counter put through a permutation keyed at random for this generator, so that each is used once, as QUIC-LB requires, and none is related to another in a way an observer could use, as it recommends against the four-pass scheme's distinguishing attacks ([§8.7](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-8.7)). This holds with and without encryption, so an endpoint need not check identifiers for collisions.
///
/// # Uniqueness between generators
///
/// The guarantee holds for one generator, which is why an endpoint keeps one for each configuration it issues under, which its workers share behind a lock, since issuing takes `&mut self`. QUIC-LB forbids reusing a nonce under a server identifier and key at all ([§8.6](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-8.6)), which also covers an endpoint restarted with the same server identifier while the key is unchanged. Two generators with the same server identifier and key share only the independence of their random permutation keys: if they issue `n₁` and `n₂` identifiers from a nonce space of `2^b` counts, they repeat about `n₁ n₂ / 2^b` nonces, with `b` at least `8 × min(nonce size, 8) − 1`, more where nonce bytes beyond eight are random: 31 bits for a 4-byte nonce, where a million identifiers before and after a restart repeat about 470, and 63 bits from 8 bytes, where they repeat about 10⁻⁷. A repeated identifier lets whoever held it first reset the connection now holding it with their copy of its stateless reset token. The random source passed to [`new`](Self::new) must therefore be unpredictable and differ for every instance; a seeded source, as in a simulation, repeats every nonce when its seed repeats.
///
/// The most significant bit of every nonce is clear: identifiers with it set are left to a router that issues them on a server's behalf, as a Retry service does. The routing design reserves it only for codepoints with Retry offload; until configurations say which those are, it is reserved on every codepoint, halving the nonce space.
pub struct ConnectionIdGenerator {
    codec: ConnectionIdCodec,
    server_id: ServerId,
    nonces: NonceSequence,
}

impl ConnectionIdGenerator {
    /// Prepares to issue identifiers carrying `server_id` under `codec`'s configuration, or returns `None` if `server_id`'s size is not the configuration's.
    pub fn new(
        codec: ConnectionIdCodec,
        server_id: ServerId,
        random: &mut impl RandomSource,
    ) -> Option<Self> {
        if server_id.as_bytes().len() != codec.configuration().server_id_size {
            return None;
        }
        let nonce_size = codec.configuration().nonce_size;
        let mut key = [0u8; 16];
        random.fill(&mut key);
        let nonces = NonceSequence::new(key, 8 * nonce_size.min(8) as u32 - 1);
        Some(Self {
            codec,
            server_id,
            nonces,
        })
    }

    /// The configuration's codec.
    pub fn codec(&self) -> &ConnectionIdCodec {
        &self.codec
    }

    /// The server identifier every identifier carries.
    pub fn server_id(&self) -> ServerId {
        self.server_id
    }

    /// The number of identifiers still to issue before the nonces run out, after which the server must change configuration or issue [unroutable](ConnectionId::unroutable) identifiers.
    pub fn remaining(&self) -> u64 {
        self.nonces.remaining()
    }

    /// Issues an identifier with `server_use` after the nonce, taking the first octet's random bits, and any nonce bytes beyond eight, from `random`.
    ///
    /// # Errors
    ///
    /// [`IssueError::Exhausted`] once every nonce is used, and [`IssueError::ServerUseSize`] if `server_use` is not the configuration's size.
    pub fn issue(
        &mut self,
        server_use: &[u8],
        random: &mut impl RandomSource,
    ) -> Result<ConnectionId, IssueError> {
        let configuration = self.codec.configuration();
        if server_use.len() != configuration.server_use_size {
            return Err(IssueError::ServerUseSize);
        }
        let mut nonce = [0u8; 18];
        let nonce = &mut nonce[..configuration.nonce_size];
        self.nonces
            .next(nonce, random)
            .ok_or(IssueError::Exhausted)?;
        let mut random_bits = [0u8; 1];
        random.fill(&mut random_bits);
        let identifier = self
            .codec
            .encode(&self.server_id, nonce, random_bits[0], server_use);
        // The sizes of the server identifier, nonce and server's bytes are the configuration's, checked above.
        Ok(identifier.expect("the generator's sizes are its configuration's"))
    }
}

impl fmt::Debug for ConnectionIdGenerator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionIdGenerator")
            .field("codec", &self.codec)
            .field("server_id", &self.server_id)
            .field("remaining", &self.remaining())
            .finish()
    }
}

/// Why no identifier was issued.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IssueError {
    /// Every nonce of the configuration has been used.
    Exhausted,
    /// The server's bytes are not the configuration's size.
    ServerUseSize,
}

impl fmt::Display for IssueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            IssueError::Exhausted => "every nonce of the configuration is used",
            IssueError::ServerUseSize => "server's bytes are not the configuration's size",
        })
    }
}

impl core::error::Error for IssueError {}

/// Unique nonces: a counter of `bits` bits, put through a keyed permutation of the same bits.
struct NonceSequence {
    aes: Aes128,
    bits: u32,
    next: u64,
}

impl NonceSequence {
    /// A sequence of `2^bits` nonces, `bits` being 2 to 63.
    fn new(key: [u8; 16], bits: u32) -> Self {
        Self {
            aes: Aes128::new(&key.into()),
            bits,
            next: 0,
        }
    }

    fn remaining(&self) -> u64 {
        (1 << self.bits) - self.next
    }

    /// Writes the next nonce, whose last eight bytes, or all if fewer, hold the permuted count, and whose bytes before them are random. Returns `None`, writing nothing, once every count is used.
    fn next(&mut self, nonce: &mut [u8], random: &mut impl RandomSource) -> Option<()> {
        if self.remaining() == 0 {
            return None;
        }
        let value = self.permute(self.next);
        self.next += 1;
        let counted = nonce.len().min(8);
        let (prefix, counter) = nonce.split_at_mut(nonce.len() - counted);
        random.fill(prefix);
        counter.copy_from_slice(&value.to_be_bytes()[8 - counted..]);
        // The most significant bit is a router's; a count of fewer than eight bytes already leaves it clear.
        nonce[0] &= 0x7f;
        Some(())
    }

    /// An unbalanced Feistel network over `bits` bits, each round XORing one part with an AES-derived function of the other, which makes it a bijection.
    fn permute(&self, value: u64) -> u64 {
        let mut value = value;
        self.aes.encrypt_with_backend(Permutation {
            bits: self.bits,
            value: &mut value,
        });
        value
    }
}

/// The permutation's rounds, run with an AES implementation's prepared keys.
struct Permutation<'a> {
    bits: u32,
    value: &'a mut u64,
}

impl BlockSizeUser for Permutation<'_> {
    type BlockSize = U16;
}

impl BlockCipherEncClosure for Permutation<'_> {
    #[inline(always)]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let round = |round: u8, input: u64| {
            let mut block = (u128::from(round) << 120 | u128::from(input)).to_be_bytes();
            let array: &mut Array<u8, U16> = (&mut block).into();
            backend.encrypt_block(array.into());
            (u128::from_be_bytes(block) >> 64) as u64
        };
        let right_bits = self.bits / 2;
        let left_mask = (1 << (self.bits - right_bits)) - 1;
        let right_mask = (1 << right_bits) - 1;
        let mut left = *self.value >> right_bits;
        let mut right = *self.value & right_mask;
        for number in 0..PERMUTATION_ROUND_COUNT {
            if number % 2 == 0 {
                left ^= round(number, right) & left_mask;
            } else {
                right ^= round(number, left) & right_mask;
            }
        }
        *self.value = left << right_bits | right;
    }
}

impl ConnectionId {
    /// A random identifier of `size` bytes, as a client chooses, or `None` if `size` exceeds [`SIZE_LIMIT`](Self::SIZE_LIMIT). A client's first Destination Connection Identifier must be at least 8 bytes ([RFC 9000 §7.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.2)).
    pub fn random(size: usize, random: &mut impl RandomSource) -> Option<Self> {
        let mut bytes = [0u8; Self::SIZE_LIMIT];
        random.fill(bytes.get_mut(..size)?);
        Some(Self::from_parts(bytes, size))
    }

    /// A random identifier of `size` bytes that no configuration routes, describing its own size, for a server without a configuration or whose nonces have run out ([QUIC-LB §3.2](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-3.2)), or `None` if `size` is 0 or exceeds [`SIZE_LIMIT`](Self::SIZE_LIMIT). QUIC-LB recommends at least 8 bytes, and that a server issue only one such identifier for a connection.
    pub fn unroutable(size: usize, random: &mut impl RandomSource) -> Option<Self> {
        if size == 0 {
            return None;
        }
        let mut bytes = [0u8; Self::SIZE_LIMIT];
        random.fill(bytes.get_mut(..size)?);
        bytes[0] = 0b111 << 5 | (size - 1) as u8;
        Some(Self::from_parts(bytes, size))
    }
}

#[cfg(test)]
mod tests;
