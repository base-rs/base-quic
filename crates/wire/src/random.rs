// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Random bytes for identifiers and nonces, from a source the caller chooses.

/// A source of unpredictable bytes, such as the operating system's, or a seeded generator for deterministic simulation.
pub trait RandomSource {
    /// Fills `output` with random bytes.
    fn fill(&mut self, output: &mut [u8]);
}

impl<T: RandomSource + ?Sized> RandomSource for &mut T {
    fn fill(&mut self, output: &mut [u8]) {
        (**self).fill(output);
    }
}

/// The operating system's random source.
///
/// # Panics
///
/// [`fill`](RandomSource::fill) panics if the operating system cannot provide random bytes, which on the supported systems happens only before the kernel has gathered entropy, or when the system call is forbidden.
#[cfg(feature = "getrandom")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom;

#[cfg(feature = "getrandom")]
impl RandomSource for SystemRandom {
    fn fill(&mut self, output: &mut [u8]) {
        // Not an invariant but a documented panic: no QUIC endpoint can continue without randomness.
        getrandom::fill(output).expect("the operating system's random source failed");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::RandomSource;

    /// A deterministic generator for tests, xorshift64.
    pub(crate) struct Sequence(pub(crate) u64);

    impl RandomSource for Sequence {
        fn fill(&mut self, output: &mut [u8]) {
            for byte in output {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *byte = self.0 as u8;
            }
        }
    }

    #[test]
    fn references_forward() {
        let mut sequence = Sequence(1);
        let mut by_reference = &mut sequence;
        let mut bytes = [0u8; 4];
        RandomSource::fill(&mut by_reference, &mut bytes);
        let mut direct = Sequence(1);
        let mut expected = [0u8; 4];
        direct.fill(&mut expected);
        assert_eq!(bytes, expected);
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn the_system_source_fills() {
        let mut bytes = [0u8; 32];
        super::SystemRandom.fill(&mut bytes);
        assert_ne!(
            bytes, [0; 32],
            "32 zero bytes from the system are vanishingly unlikely"
        );
    }
}
