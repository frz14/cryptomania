//! The crate's error type.

use std::fmt;

/// The reason that an input was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An encoded key, proof or ticket has the wrong length.
    Length {
        /// The required number of bytes.
        expected: usize,
        /// The number of bytes given.
        actual: usize,
    },
    /// A slot's number is not below [`SLOTS`](crate::SLOTS).
    SlotOutOfRange,
    /// A proof does not open its slot, or a ticket opens no position of its slot's window.
    InvalidProof,
    /// A rate has a zero denominator, or is above one.
    InvalidRate,
    /// A lottery's terms break the stated requirement.
    InvalidTerms(&'static str),
    /// A rate is above the lottery's cap.
    RateAboveCap,
    /// The schedule needs a beacon that was not supplied.
    MissingBeacon,
    /// A ticket opens a position, but the schedule does not spend that position in this slot.
    NotScheduled,
    /// The slot is a candidate, but its value is not below the rate.
    LosingTicket,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
            Self::SlotOutOfRange => f.write_str("the slot is out of range"),
            Self::InvalidProof => f.write_str("the proof does not open this slot of the key"),
            Self::InvalidRate => f.write_str("the rate is not a fraction from zero to one"),
            Self::InvalidTerms(requirement) => write!(f, "invalid terms: {requirement}"),
            Self::RateAboveCap => f.write_str("the rate is above the cap"),
            Self::MissingBeacon => f.write_str("a required beacon was not supplied"),
            Self::NotScheduled => f.write_str("the ticket is not scheduled for this slot"),
            Self::LosingTicket => f.write_str("the ticket's value is not below the rate"),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn check_length(bytes: &[u8], expected: usize) -> Result<(), Error> {
    let actual = bytes.len();
    if actual == expected {
        Ok(())
    } else {
        Err(Error::Length { expected, actual })
    }
}
