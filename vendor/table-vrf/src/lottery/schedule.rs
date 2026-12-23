//! The schedule's state machine, which the owner runs and the verifier replays.

use super::Terms;
use crate::Slot;
use crate::chains::Position;

pub struct Schedule {
    terms: Terms,
    window: u32,
    slot: u32,
    spent: u32,
}

impl Schedule {
    /// Starts at a window's first slot and position.
    pub fn at_window(terms: Terms, window: u32) -> Self {
        Self {
            terms,
            window,
            slot: window * terms.shape().window_slots,
            spent: 0,
        }
    }

    /// The first slot that is not yet decided. After the last window it is `SLOTS`.
    pub fn slot(&self) -> u32 {
        self.slot
    }

    /// The number of candidates that this window has had.
    pub fn spent(&self) -> u32 {
        self.spent
    }

    /// The epoch of the next draw.
    pub fn epoch(&self) -> u32 {
        self.terms.epoch_of(self.slot)
    }

    /// The position of the next draw.
    pub fn position(&self) -> Position {
        self.terms.position(self.window, self.spent)
    }

    /// Skips `gap` slots, and returns the candidate there unless that leaves the epoch.
    pub fn advance(&mut self, gap: u32) -> Option<Slot> {
        let shape = self.terms.shape();
        let epoch_end = (self.epoch() + 1) * shape.epoch_slots;
        let landing = self.slot + gap;

        let candidate = if landing < epoch_end {
            self.slot = landing + 1;
            self.spent += 1;
            Some(Slot(landing))
        } else {
            self.slot = epoch_end;
            None
        };

        if self.spent == shape.positions || self.terms.window_of(self.slot) != self.window {
            *self = Self::at_window(self.terms, self.window + 1);
        }
        candidate
    }
}
