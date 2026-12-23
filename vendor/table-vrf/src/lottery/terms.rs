//! What an owner registers before the beacons: its windows and its cap.

use super::fraction::Fraction;
use crate::chains::{Opening, Position};
use crate::{Error, Output, SLOTS};

/// A probability of winning a slot, as an exact ratio.
#[derive(Clone, Copy, Debug)]
pub struct Rate {
    numerator: u32,
    denominator: u32,
}

impl Rate {
    const ONE_IN_A_THOUSAND: Self = Self {
        numerator: 1,
        denominator: 1000,
    };

    /// Checks that the ratio is defined and is at most one.
    pub fn new(numerator: u32, denominator: u32) -> Result<Self, Error> {
        if denominator == 0 || numerator > denominator {
            return Err(Error::InvalidRate);
        }
        Ok(Self {
            numerator,
            denominator,
        })
    }

    /// One minus this rate, which must not be zero.
    pub(super) fn complement(self) -> Fraction {
        Fraction::from_ratio(self.denominator - self.numerator, self.denominator)
    }

    /// The numerator and denominator of `self / other`.
    fn divide(self, other: Self) -> (u64, u64) {
        (
            u64::from(self.numerator) * u64::from(other.denominator),
            u64::from(other.numerator) * u64::from(self.denominator),
        )
    }
}

impl PartialEq for Rate {
    fn eq(&self, other: &Self) -> bool {
        let (numerator, denominator) = self.divide(*other);
        numerator == denominator
    }
}

impl Eq for Rate {}

/// The share rate / cap of the candidates that win.
pub(super) struct Threshold {
    numerator: u64,
    denominator: u64,
}

impl Threshold {
    /// Whether the value cap · y / 2^256 is below the rate. The comparison is exact.
    pub fn admits(&self, y: Output) -> bool {
        Fraction::from_node(y.0).floor_times(self.denominator) < self.numerator
    }
}

/// How a lottery divides its slots and its secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// The number of slots in a window, which divides [`SLOTS`].
    pub window_slots: u32,
    /// The number of slots that share a beacon, which divides `window_slots`.
    pub epoch_slots: u32,
    /// The number m of positions in a window. Any further candidates in it are forfeited.
    pub positions: u32,
    /// The number of chains, which divides the number of windows. Each holds consecutive windows.
    pub chains: u32,
}

const BAD_WINDOW: Error = Error::InvalidTerms("a window must divide the slots");
const BAD_EPOCH: Error = Error::InvalidTerms("an epoch must divide a window");
const BAD_CHAINS: Error =
    Error::InvalidTerms("the number of chains must divide the number of windows");
const BAD_POSITIONS: Error =
    Error::InvalidTerms("a window must have at least one position, and at most one for each slot");
const BAD_CAP: Error = Error::InvalidTerms("the cap must be above zero and below one");

/// A valid [`Shape`], and the cap p on the rate of winning.
///
/// The constants are the first three rows of the table in section 3, at p = 1/1,000.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    shape: Shape,
    cap: Rate,
}

impl Terms {
    /// One beacon for all slots, with a 32-byte ticket.
    pub const ONE_BEACON: Self = Self {
        shape: Shape {
            window_slots: SLOTS,
            epoch_slots: SLOTS,
            positions: 1498,
            chains: 1,
        },
        cap: Rate::ONE_IN_A_THOUSAND,
    };

    /// A beacon in each slot, with a 32-byte ticket. The verifier reads up to 8,192 beacons.
    pub const PER_SLOT_ONE_CHAIN: Self = Self {
        shape: Shape {
            window_slots: 8192,
            epoch_slots: 1,
            positions: 24,
            chains: 1,
        },
        cap: Rate::ONE_IN_A_THOUSAND,
    };

    /// A beacon in each slot, with a 128-byte ticket. The verifier reads up to 4,096 beacons.
    pub const PER_SLOT_EIGHT_CHAINS: Self = Self {
        shape: Shape {
            window_slots: 4096,
            epoch_slots: 1,
            positions: 16,
            chains: 8,
        },
        cap: Rate::ONE_IN_A_THOUSAND,
    };

    /// Checks that the terms are well formed. It does not check that few wins are forfeited.
    pub fn new(shape: Shape, cap: Rate) -> Result<Self, Error> {
        let Shape {
            window_slots,
            epoch_slots,
            positions,
            chains,
        } = shape;
        if !SLOTS.is_multiple_of(window_slots) {
            return Err(BAD_WINDOW);
        }
        if !window_slots.is_multiple_of(epoch_slots) {
            return Err(BAD_EPOCH);
        }
        if !(SLOTS / window_slots).is_multiple_of(chains) {
            return Err(BAD_CHAINS);
        }
        if positions == 0 || positions > window_slots {
            return Err(BAD_POSITIONS);
        }
        if cap.numerator == 0 || cap.numerator >= cap.denominator {
            return Err(BAD_CAP);
        }
        Ok(Self { shape, cap })
    }

    /// The division of slots and secrets.
    pub fn shape(&self) -> Shape {
        self.shape
    }

    /// The cap p.
    pub fn cap(&self) -> Rate {
        self.cap
    }

    /// The size of an encoded ticket.
    pub fn ticket_bytes(&self) -> usize {
        Opening::size(self.tree_height())
    }

    pub(super) fn tree_height(&self) -> usize {
        self.shape.chains.trailing_zeros() as usize
    }

    fn windows_per_chain(&self) -> u32 {
        SLOTS / self.shape.window_slots / self.shape.chains
    }

    pub(super) fn chain_length(&self) -> u32 {
        self.windows_per_chain() * self.shape.positions
    }

    // The next two shift, because an owner's slot can be secret and division is variable-time.

    pub(super) fn epoch_of(&self, slot: u32) -> u32 {
        slot >> self.shape.epoch_slots.trailing_zeros()
    }

    pub(super) fn window_of(&self, slot: u32) -> u32 {
        slot >> self.shape.window_slots.trailing_zeros()
    }

    /// The position that a window uses once it has spent `spent` others.
    pub(super) fn position(&self, window: u32, spent: u32) -> Position {
        let windows = self.windows_per_chain();
        Position {
            chain: window / windows,
            step: (window % windows) * self.shape.positions + spent + 1,
        }
    }

    /// Whether an epoch holds at least one candidate on average.
    pub(super) fn has_long_epochs(&self) -> bool {
        let Rate {
            numerator,
            denominator,
        } = self.cap;
        u64::from(self.shape.epoch_slots) * u64::from(numerator) >= u64::from(denominator)
    }

    pub(super) fn threshold(&self, rate: Rate) -> Result<Threshold, Error> {
        let (numerator, denominator) = rate.divide(self.cap);
        if numerator > denominator {
            return Err(Error::RateAboveCap);
        }
        Ok(Threshold {
            numerator,
            denominator,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Node;

    #[test]
    fn the_threshold_is_exact() -> Result<(), Error> {
        let third = Terms::ONE_BEACON.threshold(Rate::new(1, 3000)?)?;
        let mut y = Node([0x5555_5555; 8]);
        assert!(third.admits(Output(y)));
        y.0[7] += 1;
        assert!(!third.admits(Output(y)));

        let all = Terms::ONE_BEACON.threshold(Rate::new(1, 1000)?)?;
        assert!(all.admits(Output(Node([u32::MAX; 8]))));
        let none = Terms::ONE_BEACON.threshold(Rate::new(0, 1)?)?;
        assert!(!none.admits(Output(Node([0; 8]))));
        Ok(())
    }
}
