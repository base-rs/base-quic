// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Connection identifiers that a stateless router can route, encoding a server identifier as [QUIC-LB](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html) describes.
//!
//! A server issues identifiers with [`ConnectionIdCodec::encode`]; a router reads the server identifier back with [`ConnectionIdCodec::server_id`]. Both hold their configurations in [`ConnectionIdCodecs`], indexed by the codepoint in each identifier's first octet, so that configurations can rotate while identifiers of the old one are still in use.

use crate::{ConnectionId, Header, ServerId};
use aes::{
    Aes128,
    cipher::{
        Array, BlockCipherDecrypt, BlockCipherEncBackend, BlockCipherEncClosure,
        BlockCipherEncrypt, BlockSizeUser, KeyInit, consts::U16,
    },
};
use core::fmt;

/// The first octet's three most significant bits, which identify the configuration an identifier uses ([QUIC-LB §3.1](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-3.1)).
const CODEPOINT_SHIFT: u32 = 5;

/// The first octet's five least significant bits, which hold the size of the rest of the identifier, or random bits ([QUIC-LB §3.3](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-3.3)).
const LOW_BITS: u8 = 0x1f;

/// The codepoint of identifiers that no configuration routes, which always describe their own size ([QUIC-LB §3.2](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-3.2)).
const UNROUTABLE: u8 = 0b111;

/// The largest server identifier and nonce together, in bytes, so that an identifier with its first octet fits in 20.
pub(crate) const PLAINTEXT_SIZE_LIMIT: usize = 19;

/// One of the seven configurations a router and its servers may have in use at once, the three most significant bits of an identifier's first octet.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Codepoint(u8);

impl Codepoint {
    /// The number of codepoints a configuration may use; the eighth, `0b111`, marks identifiers that no configuration routes.
    pub const COUNT: usize = 7;

    /// The codepoint `value`, or `None` if it is not below [`COUNT`](Self::COUNT).
    pub const fn new(value: u8) -> Option<Self> {
        if (value as usize) < Self::COUNT {
            Some(Self(value))
        } else {
            None
        }
    }

    /// The codepoint of an identifier with this first octet, or `None` if it is the unroutable `0b111`.
    pub const fn of(first_octet: u8) -> Option<Self> {
        Self::new(first_octet >> CODEPOINT_SHIFT)
    }

    /// The codepoint's value, below [`COUNT`](Self::COUNT).
    pub const fn value(self) -> u8 {
        self.0
    }
}

/// Whether an identifier with this first octet is one that no configuration routes, issued by a server without a configuration ([QUIC-LB §3.2](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-3.2)).
pub const fn is_unroutable(first_octet: u8) -> bool {
    first_octet >> CODEPOINT_SHIFT == UNROUTABLE
}

/// How the server identifier is hidden from observers.
///
/// Equality compares keys in variable time; nothing compares a key with one an attacker chooses.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ServerIdProtection {
    /// Encrypted with AES-128 under this key, so that only the router and servers can read it or link identifiers of one connection.
    Encrypted([u8; 16]),
    /// In clear text, which lets observers find the server of any connection and so link its identifiers across migration.
    ClearText,
}

impl fmt::Debug for ServerIdProtection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is never shown.
        formatter.write_str(match self {
            ServerIdProtection::Encrypted(_) => "Encrypted",
            ServerIdProtection::ClearText => "ClearText",
        })
    }
}

/// A configuration shared by a router and its servers ([QUIC-LB §5.3](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.3)).
///
/// A router and a server may differ in how they divide the plaintext between server identifier and nonce, as long as the sums agree; a router with a shorter server identifier routes to a host that then chooses among its processes by the rest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutingConfiguration {
    /// The codepoint identifiers of this configuration carry.
    pub codepoint: Codepoint,
    /// The size of the server identifier, at least 1 byte.
    pub server_id_size: usize,
    /// The size of the nonce, at least 4 bytes; with the server identifier, at most 19.
    ///
    /// Nonces without a tick, of clear-text configurations or under 8 bytes, run out after `2^(8 × min(size, 8) − 1)` identifiers, and anyone can make a server issue them by sending Initial packets from spoofed addresses, so a [`ConnectionIdGenerator`](crate::ConnectionIdGenerator) refuses nonces under 6 bytes ([`GeneratorError::NonceSize`](crate::GeneratorError::NonceSize)); watch its [`remaining`](crate::ConnectionIdGenerator::remaining) nonces.
    pub nonce_size: usize,
    /// The size of the bytes a server appends for its own use, which every server of the configuration appends alike. A router that does not know it may give 0, and then reads short headers' destination identifiers as their routable prefix alone, which routes the same.
    pub server_use_size: usize,
    /// Whether the first octet's five least significant bits hold the size of the rest of the identifier, rather than random bits.
    pub self_described_size: bool,
    /// How the server identifier is protected.
    pub protection: ServerIdProtection,
}

impl RoutingConfiguration {
    /// Base's default configuration under `codepoint`, encrypted with `key`: a 3-byte server identifier, for up to 16 million servers, and an 8-byte nonce, the smallest whose nonces carry a tick and so stay unique across restarts that follow one another ([`ConnectionIdGenerator`](crate::ConnectionIdGenerator)). Identifiers are 12 bytes.
    pub fn encrypted(codepoint: Codepoint, key: [u8; 16]) -> Self {
        Self {
            codepoint,
            server_id_size: 3,
            nonce_size: 8,
            server_use_size: 0,
            self_described_size: false,
            protection: ServerIdProtection::Encrypted(key),
        }
    }
}

/// Why a [`RoutingConfiguration`] cannot be used.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RoutingConfigurationError {
    /// The server identifier is empty, or longer than [`ServerId::SIZE_LIMIT`].
    ServerIdSize,
    /// The nonce is shorter than 4 bytes.
    NonceSize,
    /// The server identifier and nonce together exceed 19 bytes.
    PlaintextSize,
    /// The identifier, with its first octet and the server's bytes, exceeds 20 bytes.
    ConnectionIdSize,
}

impl fmt::Display for RoutingConfigurationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            RoutingConfigurationError::ServerIdSize => {
                "server identifier size is not 1 to 15 bytes"
            }
            RoutingConfigurationError::NonceSize => "nonce size is less than 4 bytes",
            RoutingConfigurationError::PlaintextSize => {
                "server identifier and nonce exceed 19 bytes"
            }
            RoutingConfigurationError::ConnectionIdSize => "connection identifier exceeds 20 bytes",
        })
    }
}

impl core::error::Error for RoutingConfigurationError {}

/// A server identifier and nonce read from an identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plaintext {
    bytes: [u8; PLAINTEXT_SIZE_LIMIT],
    server_id_size: u8,
    size: u8,
}

impl Plaintext {
    /// The server identifier.
    pub fn server_id(&self) -> ServerId {
        ServerId::from_prefix(&self.bytes, usize::from(self.server_id_size))
    }

    /// The nonce.
    pub fn nonce(&self) -> &[u8] {
        &self.bytes[usize::from(self.server_id_size)..usize::from(self.size)]
    }
}

/// The cipher, with the sizes and masks the four-pass scheme derives from a configuration.
///
/// The four-pass scheme holds each half of the plaintext in a [`Block`], zero after its bytes, so that a pass's AES block is the half with the size and pass number in its last two bytes, and the masking and XORs are single vector instructions.
#[derive(Clone)]
struct Cipher {
    aes: Aes128,
    /// The plaintext size, in bytes.
    size: usize,
    /// For each pass, the plaintext size and pass number in the last two bytes, to OR with a half.
    expansions: [Block; 4],
    /// The bits each half keeps: its bytes, less the last four bits of the left half and the first four of the right when the plaintext's size is odd.
    left_mask: Block,
    right_mask: Block,
}

impl Cipher {
    fn new(key: [u8; 16], size: usize) -> Self {
        let half = size.div_ceil(2);
        let mut left_mask = [0u8; 16];
        left_mask[..half].fill(0xff);
        let mut right_mask = left_mask;
        if size % 2 == 1 {
            left_mask[half - 1] = 0xf0;
            right_mask[0] = 0x0f;
        }
        let expansions = core::array::from_fn(|index| {
            let mut expansion = [0u8; 16];
            expansion[14] = size as u8;
            expansion[15] = index as u8 + 1;
            expansion
        });
        Self {
            aes: Aes128::new(&key.into()),
            size,
            expansions,
            left_mask,
            right_mask,
        }
    }
}

/// An AES block, or a half of the four-pass scheme.
type Block = [u8; 16];

/// The 16 bytes of `bytes` from `start`, or those there are followed by zeros; callers mask off what they do not need.
#[inline(always)]
fn load(bytes: &[u8], start: usize) -> Block {
    let rest = &bytes[start..];
    if let Some(block) = rest.first_chunk::<16>() {
        return *block;
    }
    let mut block = [0u8; 16];
    block[..rest.len()].copy_from_slice(rest);
    block
}

#[inline(always)]
fn and(left: Block, right: Block) -> Block {
    core::array::from_fn(|index| left[index] & right[index])
}

#[inline(always)]
fn or(left: Block, right: Block) -> Block {
    core::array::from_fn(|index| left[index] | right[index])
}

#[inline(always)]
fn xor(left: Block, right: Block) -> Block {
    core::array::from_fn(|index| left[index] ^ right[index])
}

/// Writes and reads the identifiers of one [`RoutingConfiguration`], with the AES key schedule prepared.
#[derive(Clone)]
pub struct ConnectionIdCodec {
    configuration: RoutingConfiguration,
    cipher: Option<Cipher>,
    /// The bytes of a block that the server identifier takes.
    server_id_mask: Block,
}

impl ConnectionIdCodec {
    /// Prepares `configuration`.
    ///
    /// # Errors
    ///
    /// A [`RoutingConfigurationError`] if a size is outside what QUIC-LB and QUIC versions 1 and 2 allow.
    pub fn new(configuration: RoutingConfiguration) -> Result<Self, RoutingConfigurationError> {
        if configuration.server_id_size == 0 || configuration.server_id_size > ServerId::SIZE_LIMIT
        {
            return Err(RoutingConfigurationError::ServerIdSize);
        }
        if configuration.nonce_size < 4 {
            return Err(RoutingConfigurationError::NonceSize);
        }
        let plaintext_size = configuration.server_id_size + configuration.nonce_size;
        if plaintext_size > PLAINTEXT_SIZE_LIMIT {
            return Err(RoutingConfigurationError::PlaintextSize);
        }
        if 1 + plaintext_size + configuration.server_use_size > ConnectionId::SIZE_LIMIT {
            return Err(RoutingConfigurationError::ConnectionIdSize);
        }
        let cipher = match configuration.protection {
            ServerIdProtection::Encrypted(key) => Some(Cipher::new(key, plaintext_size)),
            ServerIdProtection::ClearText => None,
        };
        let mut server_id_mask = [0u8; 16];
        server_id_mask[..configuration.server_id_size].fill(0xff);
        Ok(Self {
            configuration,
            cipher,
            server_id_mask,
        })
    }

    /// The configuration.
    pub fn configuration(&self) -> &RoutingConfiguration {
        &self.configuration
    }

    /// The size of the server identifier and nonce together, in bytes.
    #[inline]
    pub fn plaintext_size(&self) -> usize {
        self.configuration.server_id_size + self.configuration.nonce_size
    }

    /// The size of every identifier of this configuration, in bytes.
    #[inline]
    pub fn connection_id_size(&self) -> usize {
        1 + self.plaintext_size() + self.configuration.server_use_size
    }

    /// Writes the identifier carrying `server_id` and `nonce`, followed by `server_use`.
    ///
    /// The first octet's five least significant bits are the size of the rest when the configuration describes it, and otherwise those of `random_bits`, which should have no observable relationship to those of the connection's other identifiers. Returns `None` if a size differs from the configuration's.
    ///
    /// A nonce must never repeat for a key, nor relate observably to another; [`ConnectionIdGenerator`](crate::ConnectionIdGenerator) chooses nonces that meet both ([QUIC-LB §5.4](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.4)).
    pub fn encode(
        &self,
        server_id: &ServerId,
        nonce: &[u8],
        random_bits: u8,
        server_use: &[u8],
    ) -> Option<ConnectionId> {
        let configuration = &self.configuration;
        if server_id.as_bytes().len() != configuration.server_id_size
            || nonce.len() != configuration.nonce_size
            || server_use.len() != configuration.server_use_size
        {
            return None;
        }
        let size = self.connection_id_size();
        let plaintext_end = 1 + self.plaintext_size();
        let mut bytes = self.write_plaintext(server_id, nonce, random_bits);
        bytes[plaintext_end..size].copy_from_slice(server_use);
        if let Some(cipher) = &self.cipher {
            cipher.encrypt(&mut bytes[1..plaintext_end]);
        }
        Some(ConnectionId::from_parts(bytes, size))
    }

    /// [`encode`](Self::encode) for `N` identifiers at once, without the server's bytes, which the caller writes after the plaintext. Their AES work runs side by side, since each identifier's blocks wait on one another, leaving the processor idle between them. The sizes are the configuration's: each nonce is the first [`nonce_size`](RoutingConfiguration::nonce_size) bytes of its array.
    pub(crate) fn encode_batch<const N: usize>(
        &self,
        server_id: &ServerId,
        nonces: &[[u8; PLAINTEXT_SIZE_LIMIT]; N],
        random_bits: &[u8; N],
    ) -> [[u8; ConnectionId::SIZE_LIMIT]; N] {
        let nonce_size = self.configuration.nonce_size;
        let plaintext_end = 1 + self.plaintext_size();
        let mut identifiers: [[u8; ConnectionId::SIZE_LIMIT]; N] = core::array::from_fn(|index| {
            self.write_plaintext(server_id, &nonces[index][..nonce_size], random_bits[index])
        });
        let Some(cipher) = &self.cipher else {
            return identifiers;
        };
        if plaintext_end - 1 == 16 {
            let mut blocks: [Array<u8, U16>; N] =
                core::array::from_fn(|index| load(&identifiers[index][1..], 0).into());
            cipher.aes.encrypt_blocks(&mut blocks);
            for (identifier, block) in identifiers.iter_mut().zip(&blocks) {
                identifier[1..plaintext_end].copy_from_slice(block);
            }
            return identifiers;
        }
        let mut halves: [(Block, Block); N] =
            core::array::from_fn(|index| cipher.split(&identifiers[index][1..plaintext_end]));
        cipher.aes.encrypt_with_backend(Passes::<1, 4, N> {
            cipher,
            halves: &mut halves,
        });
        for (identifier, (left, right)) in identifiers.iter_mut().zip(halves) {
            cipher.join(left, right, &mut identifier[1..plaintext_end]);
        }
        identifiers
    }

    /// The first octet, then `server_id` and `nonce`, in clear text, whose sizes are the configuration's; the first octet's low bits as for [`encode`](Self::encode).
    #[inline(always)]
    fn write_plaintext(
        &self,
        server_id: &ServerId,
        nonce: &[u8],
        random_bits: u8,
    ) -> [u8; ConnectionId::SIZE_LIMIT] {
        let configuration = &self.configuration;
        let low_bits = if configuration.self_described_size {
            (self.connection_id_size() - 1) as u8
        } else {
            random_bits & LOW_BITS
        };
        let mut bytes = [0u8; ConnectionId::SIZE_LIMIT];
        bytes[0] = configuration.codepoint.0 << CODEPOINT_SHIFT | low_bits;
        let (server_id_bytes, rest) = bytes[1..].split_at_mut(configuration.server_id_size);
        server_id_bytes.copy_from_slice(server_id.as_bytes());
        rest[..nonce.len()].copy_from_slice(nonce);
        bytes
    }

    /// Reads the server identifier from an identifier of this configuration, a router's work for every packet. Returns `None` if `connection_id` is shorter than the first octet and plaintext.
    ///
    /// Only those bytes are read, but `connection_id` may continue past them, to the end of the packet, which lets whole blocks be loaded at once; [`ConnectionIdCodecs::route`] does this.
    ///
    /// The result is untrusted, as for [`ConnectionIdCodecs::server_id`]: any identifier of the codepoint decodes, so the caller checks that it names a server in use (QUIC-LB §4.1).
    ///
    /// With encryption, this takes three AES operations rather than four when the server identifier is no longer than the nonce, and one when the two total 16 bytes.
    #[inline]
    pub fn server_id(&self, connection_id: &[u8]) -> Option<ServerId> {
        let size = self.plaintext_size();
        let server_id_size = self.configuration.server_id_size;
        let ciphertext = connection_id.get(1..).filter(|bytes| bytes.len() >= size)?;
        let server_id =
            |block: Block| ServerId::from_block(and(block, self.server_id_mask), server_id_size);
        let Some(cipher) = &self.cipher else {
            return Some(server_id(load(ciphertext, 0)));
        };
        if size == 16 {
            let mut block = load(ciphertext, 0);
            cipher.aes.decrypt_block((&mut block).into());
            return Some(server_id(block));
        }
        let (left, right) = cipher.decrypt_left(cipher.split(ciphertext));
        if server_id_size <= size / 2 {
            return Some(server_id(left));
        }
        let right = cipher.decrypt_right(left, right);
        let mut plaintext = [[0u8; 16]; 2];
        cipher.join(left, right, &mut plaintext.as_flattened_mut()[..size]);
        Some(server_id(plaintext[0]))
    }

    /// Reads the server identifier and nonce from an identifier of this configuration, or `None` if `connection_id` is shorter than the first octet and plaintext.
    pub fn decode(&self, connection_id: &[u8]) -> Option<Plaintext> {
        let size = self.plaintext_size();
        let mut plaintext = Plaintext {
            bytes: [0; PLAINTEXT_SIZE_LIMIT],
            server_id_size: self.configuration.server_id_size as u8,
            size: size as u8,
        };
        plaintext.bytes[..size].copy_from_slice(connection_id.get(1..1 + size)?);
        if let Some(cipher) = &self.cipher {
            cipher.decrypt(&mut plaintext.bytes[..size]);
        }
        Some(plaintext)
    }
}

impl fmt::Debug for ConnectionIdCodec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionIdCodec")
            .field("configuration", &self.configuration)
            .finish_non_exhaustive()
    }
}

impl Cipher {
    /// Splits `plaintext`, which may continue past the plaintext, into halves; when its size is odd, the middle byte's high nibble goes to the left and its low to the right.
    #[inline]
    fn split(&self, plaintext: &[u8]) -> (Block, Block) {
        let half = self.size.div_ceil(2);
        (
            and(load(plaintext, 0), self.left_mask),
            and(load(plaintext, self.size - half), self.right_mask),
        )
    }

    /// Writes the halves back into `plaintext`, joining the middle nibbles when its size is odd.
    #[inline]
    fn join(&self, left: Block, right: Block, plaintext: &mut [u8]) {
        let half = self.size.div_ceil(2);
        plaintext[..half].copy_from_slice(&left[..half]);
        if self.size % 2 == 1 {
            // The middle byte is shared, and each half keeps the other's nibble clear.
            plaintext[half - 1] |= right[0];
            plaintext[half..].copy_from_slice(&right[1..half]);
        } else {
            plaintext[half..].copy_from_slice(&right[..half]);
        }
    }

    /// Runs passes `FIRST` to `LAST` of the four-pass scheme, in that order, over the halves, all within one use of the AES implementation, which on some processors prepares its keys for every use.
    #[inline]
    fn run<const FIRST: u8, const LAST: u8>(&self, halves: (Block, Block)) -> (Block, Block) {
        let mut halves = [halves];
        self.aes.encrypt_with_backend(Passes::<FIRST, LAST, 1> {
            cipher: self,
            halves: &mut halves,
        });
        halves[0]
    }

    /// Encrypts a plaintext of 5 to 19 bytes in place, with one AES block at 16 bytes and the four-pass scheme otherwise.
    fn encrypt(&self, plaintext: &mut [u8]) {
        if let Ok(block) = <&mut [u8; 16]>::try_from(&mut *plaintext) {
            self.aes.encrypt_block(block.into());
            return;
        }
        let (left, right) = self.run::<1, 4>(self.split(plaintext));
        self.join(left, right, plaintext);
    }

    /// Undoes passes 4, 3 and 2, giving the left half of the plaintext and the right half after pass 1 ([QUIC-LB §5.5.2](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.5.2)).
    #[inline]
    fn decrypt_left(&self, halves: (Block, Block)) -> (Block, Block) {
        self.run::<4, 2>(halves)
    }

    /// Undoes pass 1, after [`decrypt_left`](Self::decrypt_left), giving the right half of the plaintext.
    #[inline]
    fn decrypt_right(&self, left: Block, right: Block) -> Block {
        self.run::<1, 1>((left, right)).1
    }

    /// Decrypts a ciphertext of 5 to 19 bytes in place.
    fn decrypt(&self, ciphertext: &mut [u8]) {
        if let Ok(block) = <&mut [u8; 16]>::try_from(&mut *ciphertext) {
            self.aes.decrypt_block(block.into());
            return;
        }
        let (left, right) = self.run::<4, 1>(self.split(ciphertext));
        self.join(left, right, ciphertext);
    }
}

/// Passes `FIRST` to `LAST` of the four-pass scheme over `N` pairs of halves, run with an AES implementation's prepared keys; constant, so that the passes unroll, and each pass runs over every pair before the next, so that their AES work overlaps.
struct Passes<'a, const FIRST: u8, const LAST: u8, const N: usize> {
    cipher: &'a Cipher,
    halves: &'a mut [(Block, Block); N],
}

impl<const FIRST: u8, const LAST: u8, const N: usize> BlockSizeUser for Passes<'_, FIRST, LAST, N> {
    type BlockSize = U16;
}

impl<const FIRST: u8, const LAST: u8, const N: usize> BlockCipherEncClosure
    for Passes<'_, FIRST, LAST, N>
{
    #[inline(always)]
    fn call<B: BlockCipherEncBackend<BlockSize = U16>>(self, backend: &B) {
        let cipher = self.cipher;
        let mut pass = FIRST;
        loop {
            for (left, right) in self.halves.iter_mut() {
                // Odd passes change the right half and even the left, in either direction.
                if pass % 2 == 1 {
                    *right = xor(
                        *right,
                        round(backend, cipher, *left, pass, cipher.right_mask),
                    );
                } else {
                    *left = xor(
                        *left,
                        round(backend, cipher, *right, pass, cipher.left_mask),
                    );
                }
            }
            if pass == LAST {
                break;
            }
            pass = if FIRST < LAST { pass + 1 } else { pass - 1 };
        }
    }
}

/// The AES encryption of `expand(size, pass, input)`, keeping the bits of `mask`, for XORing with the other half ([QUIC-LB §5.4.2.2](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.4.2.2)). Always inlined, so that the AES instructions are too.
#[inline(always)]
fn round<B: BlockCipherEncBackend<BlockSize = U16>>(
    backend: &B,
    cipher: &Cipher,
    input: Block,
    pass: u8,
    mask: Block,
) -> Block {
    // A half is at most ten bytes, so it never reaches the size and pass in the last two.
    let mut block = or(input, cipher.expansions[usize::from(pass - 1)]);
    let array: &mut Array<u8, U16> = (&mut block).into();
    backend.encrypt_block(array.into());
    and(block, mask)
}

/// The configurations in use, at most one for each [`Codepoint`], for finding the one an identifier uses.
#[derive(Clone, Debug, Default)]
pub struct ConnectionIdCodecs {
    codecs: [Option<ConnectionIdCodec>; Codepoint::COUNT],
}

impl ConnectionIdCodecs {
    /// No configurations.
    pub const fn new() -> Self {
        Self {
            codecs: [const { None }; Codepoint::COUNT],
        }
    }

    /// Puts `codec` in use at its codepoint, returning the one it replaces.
    pub fn insert(&mut self, codec: ConnectionIdCodec) -> Option<ConnectionIdCodec> {
        let index = usize::from(codec.configuration.codepoint.0);
        self.codecs[index].replace(codec)
    }

    /// Takes the configuration at `codepoint` out of use.
    pub fn remove(&mut self, codepoint: Codepoint) -> Option<ConnectionIdCodec> {
        self.codecs[usize::from(codepoint.0)].take()
    }

    /// The configuration at `codepoint`.
    pub fn get(&self, codepoint: Codepoint) -> Option<&ConnectionIdCodec> {
        self.codecs[usize::from(codepoint.0)].as_ref()
    }

    /// The configuration of the identifier `connection_id`, from its first octet, or `None` if it is empty, unroutable or of a codepoint not in use.
    #[inline]
    pub fn codec(&self, connection_id: &[u8]) -> Option<&ConnectionIdCodec> {
        self.get(Codepoint::of(*connection_id.first()?)?)
    }

    /// The server identifier of `connection_id`, or `None` if it has no configuration in use or is too short for its configuration.
    ///
    /// Any identifier of a configured codepoint decodes, including the random one a client chooses for its first Initial, so the result is untrusted: the caller checks that it names a server in use and otherwise routes as for an identifier that does not decode (QUIC-LB §4.1).
    #[inline]
    pub fn server_id(&self, connection_id: &[u8]) -> Option<ServerId> {
        self.codec(connection_id)?.server_id(connection_id)
    }

    /// The server identifier of the packet whose header is `header`, a router's work for every packet: [`server_id`](Self::server_id) of its destination identifier, read with the bytes after it so that whole blocks can be loaded. Like that, the result is untrusted until checked against the servers in use.
    #[inline]
    pub fn route(&self, header: &Header<'_>) -> Option<ServerId> {
        let destination = header.destination();
        let codec = self.codec(destination)?;
        if destination.len() <= codec.plaintext_size() {
            return None;
        }
        codec.server_id(header.destination_onward())
    }

    /// The size of an identifier from its first octet, the first of `connection_id`, for reading short headers: that of its configuration, or for an unroutable identifier the size it describes. Returns `None` for an empty slice, a codepoint not in use, or an unroutable identifier describing more than [`ConnectionId::SIZE_LIMIT`](crate::ConnectionId::SIZE_LIMIT) bytes, which versions 1 and 2 do not allow.
    ///
    /// Pass it to [`Header::parse`](crate::Header::parse) as `|rest| codecs.connection_id_size(rest)`.
    #[inline]
    pub fn connection_id_size(&self, connection_id: &[u8]) -> Option<usize> {
        let &first_octet = connection_id.first()?;
        if is_unroutable(first_octet) {
            let size = 1 + usize::from(first_octet & LOW_BITS);
            return (size <= crate::ConnectionId::SIZE_LIMIT).then_some(size);
        }
        self.codec(connection_id)
            .map(ConnectionIdCodec::connection_id_size)
    }
}

#[cfg(test)]
mod tests;
