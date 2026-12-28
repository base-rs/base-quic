// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! Hexadecimal `Debug` output for byte strings.

use core::fmt;

/// Writes `name(0a1b…)`.
pub(crate) fn debug(formatter: &mut fmt::Formatter<'_>, name: &str, bytes: &[u8]) -> fmt::Result {
    formatter.write_str(name)?;
    formatter.write_str("(")?;
    for byte in bytes {
        write!(formatter, "{byte:02x}")?;
    }
    formatter.write_str(")")
}

#[cfg(test)]
mod tests {
    use super::debug;
    use core::fmt;
    use std::format;

    struct Hex<'a>(&'a [u8]);

    impl fmt::Debug for Hex<'_> {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            debug(formatter, "Hex", self.0)
        }
    }

    /// A sink that fails once it has accepted `writes` pieces.
    struct FailingWriter {
        writes: usize,
    }

    impl fmt::Write for FailingWriter {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            self.writes = self.writes.checked_sub(1).ok_or(fmt::Error)?;
            Ok(())
        }
    }

    #[test]
    fn writes_hexadecimal() {
        assert_eq!(format!("{:?}", Hex(&[0x0a, 0xff])), "Hex(0aff)");
        assert_eq!(format!("{:?}", Hex(&[])), "Hex()");
    }

    #[test]
    fn passes_on_a_failing_sink() {
        let mut counter = FailingWriter { writes: usize::MAX };
        fmt::write(&mut counter, format_args!("{:?}", Hex(&[1, 2]))).unwrap();
        let writes = usize::MAX - counter.writes;
        // Failing at each write in turn, within the name, a byte or the closing parenthesis, fails the whole.
        for writes in 0..writes {
            assert!(
                fmt::write(
                    &mut FailingWriter { writes },
                    format_args!("{:?}", Hex(&[1, 2]))
                )
                .is_err()
            );
        }
    }
}
