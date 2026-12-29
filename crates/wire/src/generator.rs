// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Issuing connection identifiers: routable ones for servers ([QUIC-LB §5.4](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.4), [§8.6](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-8.6)), and random or unroutable ones.

use crate::routing::PLAINTEXT_SIZE_LIMIT;
use crate::{ConnectionId, ConnectionIdCodec, RandomSource, ServerId, ServerIdProtection};
use aes::{
    Aes128,
    cipher::{
        Array, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser,
        KeyInit, consts::U16,
    },
};
use core::{fmt, time::Duration};

/// The rounds of the permutation that turns a count into a nonce. Four make a Feistel network a strong pseudorandom permutation only asymptotically, and halves here may be as small as 15 bits, so it takes eight, as small-domain format-preserving encryption does (FF3-1 takes eight, FF1 ten), since its output may be seen in clear text.
const PERMUTATION_ROUND_COUNT: u8 = 8;

/// The size of nonce from which encrypted configurations prefix their nonces with time, so that nonces stay unique across restarts.
const TIMED_NONCE_SIZE: usize = 8;
/// The smallest nonce a generator issues, which carries no tick; see [`GeneratorError::NonceSize`].
const UNTIMED_NONCE_SIZE_LOWER_LIMIT: usize = 6;

/// The bits of a time-prefixed nonce that hold the tick, in seconds: 136 years.
const TICK_BITS: u32 = 32;

/// The furthest ahead of the wall clock a tick may start for a generator to wait for it: a generator's first tick starts within a second of the clock, as does a tick renewed within its second, so a tick further ahead means the clock stepped back. It is also how much older than the reading a tick was chosen from a reading may be and still be taken as one that arrived late rather than as a step back.
const WAIT_LIMIT: Duration = Duration::from_secs(1);

/// The count of identifiers a generator prepares at once. One takes about a dozen AES blocks, each waiting on the one before, so the processor runs several side by side in about the time of one.
const BATCH_LENGTH: usize = 8;

/// Issues a server's routable identifiers under one configuration, never repeating a nonce.
///
/// Nonces are the successive values of a counter put through a permutation keyed at random, so that none is related to another in a way an observer could use, as QUIC-LB recommends against the four-pass scheme's distinguishing attacks ([§8.7](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-8.7)). Within one generator each is used once, as QUIC-LB requires ([§8.6](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-8.6)), so an endpoint need not check identifiers for collisions. An endpoint keeps one generator for each configuration it issues under, which its workers share behind a lock, since issuing takes `&mut self`.
///
/// # Uniqueness across restarts
///
/// QUIC-LB forbids reusing a nonce under a server identifier and key at all, which covers an endpoint restarted with the same server identifier while the key is unchanged. A repeated identifier lets whoever held it first reset the connection now holding it with their copy of its stateless reset token.
///
/// With encryption and nonces of at least 8 bytes, each nonce carries a tick, whole seconds since [`EPOCH`](Self::EPOCH), so that successive instances never share one. A generator takes the tick after the second it is made in, and issues nothing until that second begins. It stays on a tick until the tick's counts are used, 2^31 at 8 bytes, which at 10⁵ identifiers a second lasts hours, then moves to the current second, or to the next tick if the clock has not passed it. So a generator made after its predecessor last issued, even within the same second, takes a later tick than any its predecessor issued under. The tick is XORed with a fixed, public mix of the permuted count: the count still determines it, but no bit of the plaintext beyond the server identifier and the reserved bit stays constant across identifiers, which would otherwise let an observer distinguish the four-pass scheme's ciphertexts without knowing any plaintext. Ticks run out 136 years after the epoch.
///
/// That guarantee holds only for instances that follow one another. At most one generator may be live for a server identifier and key, across every process and host, and each must be made after its predecessor has stopped issuing, from a wall clock that does not go back, including when the server identifier moves to another host. Generators that are live at the same time can share a tick, as workers started together, or an instance draining while its replacement starts, can: two that issue `n₁` and `n₂` identifiers in a shared tick repeat about `n₁ n₂ / 2^31` nonces at 8 bytes, which for an hour each at 10⁵ identifiers a second is about 60 million. Workers therefore share one generator, and instances that overlap, including a replacement started before its predecessor finishes draining, need different server identifiers.
///
/// [`new`](Self::new) refuses a clock before the epoch, as on a host that started without a real-time clock. A clock that steps back, as after a virtual machine is restored or the time is stepped, does not stop a generator issuing. It waits only while its tick starts at most a second ahead of the clock and has not been issued on, and otherwise keeps issuing on its tick and the ones after it, which only go up, so that its own nonces never repeat, reporting in [`clock_behind`](Self::clock_behind) the identifiers it issued while the clock read more than a second before their tick's start. Across instances a step back keeps nonces apart only by chance, at the rate above: an instance made on a clock that stepped back can take a tick an earlier instance used, or one this generator issued on ahead of the clock. Start endpoints after the clock is synchronised.
///
/// A generator cannot tell a reading that arrived late from a clock that stepped back. Readings up to a second older than the one its current tick was chosen from are taken as late, and keep it waiting for that tick; older ones are taken as a step back. Workers sharing a generator should read the clock while holding it, so that readings arrive in order.
///
/// [`EPOCH`](Self::EPOCH), the tick's width, the mask and the layout of the nonce are a contract between versions of this crate issuing under one server identifier and key, since an upgrade is a restart: a change to any of them needs a new key.
///
/// Clear-text configurations, whose nonces must show no observable relationship and so cannot carry a tick ([§5.4](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.4)), and nonces of 6 or 7 bytes, too small for a tick and a useful count, have no tick. Their instances share only the independence of their random permutation keys: two instances issuing `n₁` and `n₂` identifiers repeat about `n₁ n₂ / 2^b` nonces, with `b` at least `8 × min(nonce size, 8) − 1`, more where nonce bytes beyond eight are random, which for a 6-byte nonce is about 0.007 for a million identifiers each, one repeat in about 140 such pairs of instances. Each instance of an endpoint under such a configuration therefore needs its own server identifier, or a new configuration, before it issues.
///
/// In every case the random source passed to [`new`](Self::new) and [`issue`](Self::issue) must be unpredictable and differ for every instance; a seeded source, as in a simulation, repeats every nonce when its seed and the clock repeat.
///
/// It prepares identifiers eight at a time, so that their AES work runs side by side, and issues them in order. It issues a prepared one only at a reading no earlier than the start of its tick, otherwise issuing one at a time from the counts after the prepared ones, and drops those prepared when that renews the tick. So its identifiers are those it would issue one at a time, but for the first octet's random bits and their order within a tick, and except that those dropped at a renewal are never issued, so that after readings before their tick it may renew sooner.
///
/// The most significant bit of every nonce is clear: identifiers with it set are left to a router that issues them on a server's behalf, as a Retry service does. The routing design reserves it only for codepoints with Retry offload; until configurations say which those are, it is reserved on every codepoint, halving the nonce space.
pub struct ConnectionIdGenerator {
    codec: ConnectionIdCodec,
    server_id: ServerId,
    nonces: NonceSequence,
    prepared: Prepared,
}

/// Identifiers a generator prepared, which it issues in order: their first octet, server identifier and nonce, encrypted, without the server's bytes, which each issue writes after them.
struct Prepared {
    identifiers: [[u8; ConnectionId::SIZE_LIMIT]; BATCH_LENGTH],
    /// The next to issue, [`BATCH_LENGTH`] once all are issued.
    next: usize,
    /// The start of the tick their nonces carry, before which they are not issued, or zero without one.
    start: Duration,
}

impl Prepared {
    const NONE: Self = Self {
        identifiers: [[0; ConnectionId::SIZE_LIMIT]; BATCH_LENGTH],
        next: BATCH_LENGTH,
        start: Duration::ZERO,
    };

    /// The count not yet issued.
    fn length(&self) -> usize {
        BATCH_LENGTH - self.next
    }
}

impl ConnectionIdGenerator {
    /// The wall-clock time, since the Unix epoch, from which nonces count their ticks: 2026-01-01 at 00:00 UTC.
    pub const EPOCH: Duration = Duration::from_secs(1_767_225_600);

    /// Prepares to issue identifiers carrying `server_id` under `codec`'s configuration, at the wall-clock `time` since the Unix epoch.
    ///
    /// # Errors
    ///
    /// [`GeneratorError::ServerIdSize`] if `server_id`'s size is not the configuration's, [`GeneratorError::NonceSize`] if its nonces are shorter than 6 bytes, and [`GeneratorError::Clock`] if the configuration's nonces carry a tick and `time` is before [`EPOCH`](Self::EPOCH).
    pub fn new(
        codec: ConnectionIdCodec,
        server_id: ServerId,
        time: Duration,
        random: &mut impl RandomSource,
    ) -> Result<Self, GeneratorError> {
        let configuration = codec.configuration();
        if server_id.as_bytes().len() != configuration.server_id_size {
            return Err(GeneratorError::ServerIdSize);
        }
        let nonce_size = configuration.nonce_size;
        let encrypted = matches!(configuration.protection, ServerIdProtection::Encrypted(_));
        // Nonces this short carry no tick.
        if nonce_size < UNTIMED_NONCE_SIZE_LOWER_LIMIT {
            return Err(GeneratorError::NonceSize);
        }
        let nonces = if encrypted && nonce_size >= TIMED_NONCE_SIZE {
            let seconds = seconds_since_epoch(time).ok_or(GeneratorError::Clock)?;
            let bits = (8 * nonce_size as u32 - 1 - TICK_BITS).min(63);
            NonceSequence::timed(random_key(random), bits, seconds + 1, TICK_BITS, time)
        } else {
            NonceSequence::new(random_key(random), 8 * nonce_size.min(8) as u32 - 1)
        };
        Ok(Self {
            codec,
            server_id,
            nonces,
            prepared: Prepared::NONE,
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

    /// How much is left at the wall-clock `time` before the nonces run out, after which the server must change configuration or issue [unroutable](ConnectionId::unroutable) identifiers: the time before the ticks run out, or for nonces without a tick, the number of identifiers.
    pub fn remaining(&self, time: Duration) -> Remaining {
        match self.nonces.remaining(time) {
            Remaining::Count(count) => Remaining::Count(count + self.prepared.length() as u64),
            remaining => remaining,
        }
    }

    /// The identifiers issued while the wall clock read more than a second before their tick's start, as after the clock stepped back, since the generator was made, for an endpoint to count and log.
    pub fn clock_behind(&self) -> ClockBehind {
        self.nonces.behind
    }

    /// Issues an identifier at the wall-clock `time` since the Unix epoch, which must be the clock's current reading, read while holding the generator, and never a later time such as a [`NotBefore`](IssueError::NotBefore) value: a nonce issued ahead of the clock lets an instance started after this one, within that second, share its tick. The identifier has `server_use` after the nonce; the first octet's random bits, and any nonce bytes the count and tick leave, come from `random`, or for an identifier prepared in a batch, from the `random` of the call that prepared it, which matters only to a caller passing different sources.
    ///
    /// # Errors
    ///
    /// - [`IssueError::NotBefore`] while the generator's tick starts at most a second ahead of the clock and has not been issued on: just after it starts, or after its tick's counts run out before the clock reaches the next; or of a reading up to a second older than the one the tick was chosen from. A tick further ahead, after the clock stepped back, is issued on, and counted in [`clock_behind`](Self::clock_behind).
    /// - [`IssueError::Exhausted`] once every nonce is used.
    /// - [`IssueError::ServerUseSize`] if `server_use` is not the configuration's size.
    pub fn issue(
        &mut self,
        server_use: &[u8],
        time: Duration,
        random: &mut impl RandomSource,
    ) -> Result<ConnectionId, IssueError> {
        let configuration = self.codec.configuration();
        if server_use.len() != configuration.server_use_size {
            return Err(IssueError::ServerUseSize);
        }
        if self.prepared.next == BATCH_LENGTH {
            self.prepare(time, random);
        }
        if self.prepared.next < BATCH_LENGTH && time >= self.prepared.start {
            let mut bytes = self.prepared.identifiers[self.prepared.next];
            self.prepared.next += 1;
            let size = self.codec.connection_id_size();
            bytes[size - server_use.len()..size].copy_from_slice(server_use);
            return Ok(ConnectionId::from_parts(bytes, size));
        }
        // Prepared identifiers are left only while the clock reads before their tick, which this issue may renew.
        let tick = self.nonces.ticks.map(|ticks| ticks.tick);
        let mut nonce = [0u8; 18];
        let nonce = &mut nonce[..self.codec.configuration().nonce_size];
        // A renewal drops them even when its tick then waits.
        let written = self.nonces.next(nonce, time, random);
        if self.nonces.ticks.map(|ticks| ticks.tick) != tick {
            self.prepared.next = BATCH_LENGTH;
        }
        written?;
        let mut random_bits = [0u8; 1];
        random.fill(&mut random_bits);
        let identifier = self
            .codec
            .encode(&self.server_id, nonce, random_bits[0], server_use);
        // The sizes of the server identifier, nonce and server's bytes are the configuration's, checked above.
        Ok(identifier.expect("the generator's sizes are its configuration's"))
    }
}

impl ConnectionIdGenerator {
    /// Prepares the next [`BATCH_LENGTH`] identifiers, if issuing each at the wall-clock `time` would write its nonce on the current tick without waiting, renewing it or running out; otherwise leaves none prepared, for [`issue`](Self::issue) to issue one at a time.
    fn prepare(&mut self, time: Duration, random: &mut impl RandomSource) {
        let nonce_size = self.codec.configuration().nonce_size;
        let mut nonces = [[0u8; PLAINTEXT_SIZE_LIMIT]; BATCH_LENGTH];
        let Some(start) = self
            .nonces
            .next_batch(&mut nonces, nonce_size, time, random)
        else {
            return;
        };
        let mut random_bits = [0u8; BATCH_LENGTH];
        random.fill(&mut random_bits);
        self.prepared = Prepared {
            identifiers: self
                .codec
                .encode_batch(&self.server_id, &nonces, &random_bits),
            next: 0,
            start,
        };
    }
}

impl fmt::Debug for ConnectionIdGenerator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionIdGenerator")
            .field("codec", &self.codec)
            .field("server_id", &self.server_id)
            .field("tick", &self.nonces.ticks.map(|ticks| ticks.tick))
            // Within the current tick, for nonces with one.
            .field("count", &(self.nonces.next - self.prepared.length() as u64))
            .field("clock_behind", &self.nonces.behind)
            .finish()
    }
}

/// The identifiers a generator issued while the wall clock read more than a second before their tick's start.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct ClockBehind {
    /// The count of identifiers issued so.
    pub count: u64,
    /// The furthest the clock read before the start of the tick an identifier was issued on.
    pub largest: Duration,
}

/// What is left of a generator's nonces.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Remaining {
    /// The time before the ticks run out.
    Time(Duration),
    /// The number of identifiers, for nonces without a tick.
    Count(u64),
}

/// Why no generator was made.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum GeneratorError {
    /// The server identifier is not the configuration's size.
    ServerIdSize,
    /// The configuration's nonces are shorter than 6 bytes.
    ///
    /// Nonces that short carry no tick, so they run out after `2^(8 × size − 1)` identifiers, after which the generator issues none, and anyone can make a server issue them by sending Initial packets from spoofed addresses: 4-byte nonces would run out in about half an hour at a million packets a second, and 5-byte ones in about six days, where 6-byte ones last about four and a half years. QUIC-LB allows them ([§5.4](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html#section-5.4)), and a [`ConnectionIdCodec`] still decodes them, for routing to servers that issue them.
    NonceSize,
    /// The wall clock is before [`ConnectionIdGenerator::EPOCH`], so its ticks could repeat an earlier instance's.
    Clock,
}

impl fmt::Display for GeneratorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            GeneratorError::ServerIdSize => "server identifier is not the configuration's size",
            GeneratorError::NonceSize => "nonces are shorter than 6 bytes",
            GeneratorError::Clock => "wall clock is before the nonce epoch",
        })
    }
}

impl core::error::Error for GeneratorError {}

/// Why no identifier was issued.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IssueError {
    /// The generator's tick begins at this wall-clock time, since the Unix epoch; issue again then.
    NotBefore(Duration),
    /// Every nonce of the configuration has been used.
    Exhausted,
    /// The server's bytes are not the configuration's size.
    ServerUseSize,
}

impl fmt::Display for IssueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IssueError::NotBefore(time) => write!(
                formatter,
                "the generator's tick begins {} seconds after the Unix epoch",
                time.as_secs()
            ),
            IssueError::Exhausted => {
                formatter.write_str("every nonce of the configuration is used")
            }
            IssueError::ServerUseSize => {
                formatter.write_str("server's bytes are not the configuration's size")
            }
        }
    }
}

impl core::error::Error for IssueError {}

/// Whole seconds from [`ConnectionIdGenerator::EPOCH`] to `time`, or `None` before it.
fn seconds_since_epoch(time: Duration) -> Option<u64> {
    Some(time.checked_sub(ConnectionIdGenerator::EPOCH)?.as_secs())
}

fn random_key(random: &mut impl RandomSource) -> [u8; 16] {
    let mut key = [0u8; 16];
    random.fill(&mut key);
    key
}

/// The finaliser of SplitMix64: a fixed, public and nonlinear mix of a permuted count, which masks the tick.
fn mix(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Unique nonces: a counter of `bits` bits, put through a keyed permutation of the same bits, in a tick when nonces carry one.
struct NonceSequence {
    aes: Aes128,
    bits: u32,
    next: u64,
    ticks: Option<Ticks>,
    /// The wall-clock reading the current tick was chosen from, at creation or renewal.
    chosen_at: Duration,
    behind: ClockBehind,
}

/// The tick of a time-prefixed sequence: whole seconds since the epoch, in `bits` bits of the nonce.
#[derive(Clone, Copy)]
struct Ticks {
    tick: u64,
    bits: u32,
}

impl NonceSequence {
    /// A sequence of `2^bits` nonces, `bits` being 2 to 63.
    fn new(key: [u8; 16], bits: u32) -> Self {
        Self {
            aes: Aes128::new(&key.into()),
            bits,
            next: 0,
            ticks: None,
            chosen_at: Duration::ZERO,
            behind: ClockBehind::default(),
        }
    }

    /// A sequence of `2^bits` nonces a tick, from `tick`, which takes `tick_bits` bits of the nonce; `bits` is at most the count's share of the nonce.
    fn timed(key: [u8; 16], bits: u32, tick: u64, tick_bits: u32, chosen_at: Duration) -> Self {
        Self {
            ticks: Some(Ticks {
                tick,
                bits: tick_bits,
            }),
            chosen_at,
            ..Self::new(key, bits)
        }
    }

    fn remaining(&self, time: Duration) -> Remaining {
        match self.ticks {
            Some(ticks) => {
                let end = ConnectionIdGenerator::EPOCH + Duration::from_secs(1 << ticks.bits);
                Remaining::Time(end.saturating_sub(time))
            }
            None => Remaining::Count((1 << self.bits) - self.next),
        }
    }

    /// Writes the next nonce at the wall-clock `time`, writing nothing on failure.
    ///
    /// Without a tick, the last eight bytes, or all if fewer, hold the permuted count, and the bytes before them are random. With one, the nonce begins with the clear most significant bit, the tick XORed with [`mix`] of the permuted count, then the permuted count, filling at most 12 bytes; any bytes after are random.
    fn next(
        &mut self,
        nonce: &mut [u8],
        time: Duration,
        random: &mut impl RandomSource,
    ) -> Result<(), IssueError> {
        let Some(ticks) = &mut self.ticks else {
            if self.next >> self.bits != 0 {
                return Err(IssueError::Exhausted);
            }
            let value = self.permute(self.next);
            self.next += 1;
            write_untimed(nonce, value, random);
            return Ok(());
        };
        if self.next >> self.bits != 0 {
            // A new tick, with a new key, so that a tick the clock repeats is still kept apart by chance.
            let now = seconds_since_epoch(time).unwrap_or(0);
            // The old tick's start is a reading at least as late as the generator has had, unless the clock stepped back, which a late reading must not lose.
            self.chosen_at =
                time.max(ConnectionIdGenerator::EPOCH + Duration::from_secs(ticks.tick));
            ticks.tick = now.max(ticks.tick + 1);
            self.aes = Aes128::new(&random_key(random).into());
            self.next = 0;
        }
        if ticks.tick >> ticks.bits != 0 {
            return Err(IssueError::Exhausted);
        }
        let ticks = *ticks;
        let start = ConnectionIdGenerator::EPOCH + Duration::from_secs(ticks.tick);
        if time < start {
            return self.next_ahead(nonce, ticks, start, time, random);
        }
        self.write(nonce, ticks, random);
        Ok(())
    }

    /// [`next`](Self::next) for a tick that starts after the wall-clock `time`, which waits only for a tick that has not been issued on, unless `time` is more than a second older than the reading the tick was chosen from. Waiting for it keeps an instance made in the same second off the tick. A tick already issued on is exposed already, so issuing more on it changes nothing. A tick further ahead means the clock stepped back, which already leaves instances apart only by chance, and waiting would stop the server issuing for as long as the step, so the nonce is written, and counted if the clock reads more than a second before the tick's start. Kept out of line, and returning rather than rejoining `next`, so that the usual path is as it would be without it.
    #[cold]
    #[inline(never)]
    fn next_ahead(
        &mut self,
        nonce: &mut [u8],
        ticks: Ticks,
        start: Duration,
        time: Duration,
        random: &mut impl RandomSource,
    ) -> Result<(), IssueError> {
        if self.next == 0 {
            // A tick not issued on was chosen, at creation or at a renewal that could not issue on it, from a reading less than a second before its start.
            debug_assert!(start - WAIT_LIMIT <= self.chosen_at && self.chosen_at < start);
            // So a reading up to a second older than that one, which arrived late, as when a worker reads the clock before taking the generator's lock, leaves the tick within a second, and one older still means the clock stepped back.
            if time.saturating_add(WAIT_LIMIT) >= self.chosen_at {
                return Err(IssueError::NotBefore(start));
            }
        }
        let behind = start - time;
        if behind > WAIT_LIMIT {
            self.behind.count += 1;
            self.behind.largest = self.behind.largest.max(behind);
        }
        self.write(nonce, ticks, random);
        Ok(())
    }

    /// Writes the next nonce of `ticks`.
    #[inline(always)]
    fn write(&mut self, nonce: &mut [u8], ticks: Ticks, random: &mut impl RandomSource) {
        let value = self.permute(self.next);
        self.next += 1;
        self.write_timed(nonce, ticks, value, random);
    }

    /// Writes the next `N` nonces of `size` bytes into the starts of `nonces`, if [`next`](Self::next) at the wall-clock `time` would write each without waiting, renewing its tick or running out, returning the start of their tick, or zero without one; otherwise writes nothing and returns `None`.
    fn next_batch<const N: usize>(
        &mut self,
        nonces: &mut [[u8; PLAINTEXT_SIZE_LIMIT]; N],
        size: usize,
        time: Duration,
        random: &mut impl RandomSource,
    ) -> Option<Duration> {
        if self.next + N as u64 > 1 << self.bits {
            return None;
        }
        let start = match self.ticks {
            Some(ticks) => {
                let start = ConnectionIdGenerator::EPOCH + Duration::from_secs(ticks.tick);
                if ticks.tick >> ticks.bits != 0 || time < start {
                    return None;
                }
                start
            }
            None => Duration::ZERO,
        };
        let mut values: [u64; N] = core::array::from_fn(|index| self.next + index as u64);
        self.aes.encrypt_with_backend(Permutation {
            bits: self.bits,
            values: &mut values,
        });
        self.next += N as u64;
        for (nonce, value) in nonces.iter_mut().zip(values) {
            let nonce = &mut nonce[..size];
            match self.ticks {
                Some(ticks) => self.write_timed(nonce, ticks, value, random),
                None => write_untimed(nonce, value, random),
            }
        }
        Some(start)
    }

    /// Writes a nonce of `ticks` with the permuted count `value`.
    #[inline(always)]
    fn write_timed(
        &self,
        nonce: &mut [u8],
        ticks: Ticks,
        value: u64,
        random: &mut impl RandomSource,
    ) {
        let head_bits = (8 * nonce.len() as u32).min(1 + ticks.bits + 63);
        let count_bits = head_bits - 1 - ticks.bits;
        debug_assert!(self.bits <= count_bits, "the count overlaps the tick");
        let tick = (ticks.tick ^ mix(value)) & ((1 << ticks.bits) - 1);
        let head = (u128::from(tick) << count_bits | u128::from(value)).to_be_bytes();
        let (written, rest) = nonce.split_at_mut(head_bits as usize / 8);
        written.copy_from_slice(&head[16 - written.len()..]);
        random.fill(rest);
    }

    /// An unbalanced Feistel network over `bits` bits, each round XORing one part with an AES-derived function of the other, which makes it a bijection.
    fn permute(&self, value: u64) -> u64 {
        let mut values = [value];
        self.aes.encrypt_with_backend(Permutation {
            bits: self.bits,
            values: &mut values,
        });
        values[0]
    }
}

/// Writes a nonce without a tick, with the permuted count `value` in its last eight bytes, or all if fewer, and random bytes before them.
#[inline(always)]
fn write_untimed(nonce: &mut [u8], value: u64, random: &mut impl RandomSource) {
    let counted = nonce.len().min(8);
    let (prefix, counter) = nonce.split_at_mut(nonce.len() - counted);
    random.fill(prefix);
    counter.copy_from_slice(&value.to_be_bytes()[8 - counted..]);
    // The most significant bit is a router's; a count of fewer than eight bytes already leaves it clear.
    nonce[0] &= 0x7f;
}

/// The permutation's rounds over `N` values, run with an AES implementation's prepared keys; each round runs over every value before the next, so that their AES work overlaps.
struct Permutation<'a, const N: usize> {
    bits: u32,
    values: &'a mut [u64; N],
}

impl<const N: usize> BlockSizeUser for Permutation<'_, N> {
    type BlockSize = U16;
}

impl<const N: usize> BlockCipherEncClosure for Permutation<'_, N> {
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
        let mut halves = self
            .values
            .map(|value| (value >> right_bits, value & right_mask));
        for number in 0..PERMUTATION_ROUND_COUNT {
            for (left, right) in &mut halves {
                if number % 2 == 0 {
                    *left ^= round(number, *right) & left_mask;
                } else {
                    *right ^= round(number, *left) & right_mask;
                }
            }
        }
        for (value, (left, right)) in self.values.iter_mut().zip(halves) {
            *value = left << right_bits | right;
        }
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
