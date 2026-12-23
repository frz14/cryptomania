//! Computes the verifier's gap draws sixteen at a time.
//!
//! Each draw decides which comes next, so a batch is a guess. If epochs are long, the next draws
//! are probably by the next positions in this epoch. If they are short, they are probably by this
//! position in the next epochs. A wrong guess costs only time.

use super::fraction::Fraction;
use super::schedule::Schedule;
use super::{Beacons, PublicKey};
use crate::chains::Position;
use crate::node::{LANES, Lanes, Node};
use crate::sha256::Sha256;
use crate::{Error, hash};

/// Names a draw within a window.
#[derive(Clone, Copy)]
struct DrawId {
    spent: u32,
    epoch: u32,
}

#[derive(Clone, Copy)]
enum Guess {
    NextPositions,
    NextEpochs,
}

impl Guess {
    /// The draw in `lane` of a batch that begins with `first`.
    fn lane(self, first: DrawId, lane: usize) -> DrawId {
        match self {
            Self::NextPositions => DrawId {
                spent: first.spent + lane as u32,
                epoch: first.epoch,
            },
            Self::NextEpochs => DrawId {
                spent: first.spent,
                epoch: first.epoch + lane as u32,
            },
        }
    }

    /// The positions of a batch that begins at `position`, after `spent` others.
    fn positions(
        self,
        key: &PublicKey,
        secrets: &[Node],
        spent: u32,
        position: Position,
    ) -> Sha256<Lanes> {
        let first = DrawId { spent, epoch: 0 };
        let mut steps = [0; LANES];
        let mut gathered = Node::ZERO;
        for lane in 0..LANES {
            let id = self.lane(first, lane);
            steps[lane] = position.step + (id.spent - spent);
            if (id.spent as usize) < secrets.len() {
                gathered.set_lane(lane, &secrets[id.spent as usize]);
            }
        }
        let account = key.account.node();
        hash::draws_lanes(&key.root, &account, position.chain, Lanes(steps), &gathered)
    }
}

/// The gap draws of one window. Each call must be given the same key, secrets and beacons, and the
/// secrets start at the window's first position.
pub struct Lookahead {
    guess: Guess,
    /// The positions of the last batch, and the first one's value of `spent`.
    positions: Sha256<Lanes>,
    spent: u32,
    /// The last batch, its first draw, and its first unused lane.
    draws: Node<Lanes>,
    first: DrawId,
    next_lane: usize,
}

impl Lookahead {
    /// The schedule must be at the start of its window.
    pub fn new(key: &PublicKey, secrets: &[Node], schedule: &Schedule) -> Self {
        let guess = if key.terms.has_long_epochs() {
            Guess::NextPositions
        } else {
            Guess::NextEpochs
        };
        Self {
            guess,
            positions: guess.positions(key, secrets, 0, schedule.position()),
            spent: 0,
            draws: Node::ZERO,
            first: DrawId { spent: 0, epoch: 0 },
            next_lane: LANES,
        }
    }

    /// The draw that `schedule` needs next. Its position must be among the secrets.
    pub fn next_draw(
        &mut self,
        key: &PublicKey,
        secrets: &[Node],
        beacons: Beacons<'_>,
        schedule: &Schedule,
    ) -> Result<Fraction, Error> {
        let wanted = DrawId {
            spent: schedule.spent(),
            epoch: schedule.epoch(),
        };
        // Lanes beyond the last secret or beacon hold junk, which must never be returned.
        debug_assert!((wanted.spent as usize) < secrets.len());
        beacons.get(wanted.epoch)?;

        if self.next_lane < LANES {
            let ready = self.guess.lane(self.first, self.next_lane);
            if ready.spent == wanted.spent && ready.epoch == wanted.epoch {
                let draw = self.draws.lane(self.next_lane);
                self.next_lane += 1;
                return Ok(Fraction::from_node(draw));
            }
        }

        if self.spent != wanted.spent {
            let position = schedule.position();
            self.positions = self.guess.positions(key, secrets, wanted.spent, position);
            self.spent = wanted.spent;
        }
        self.draws = self.draw_batch(beacons, wanted);
        self.first = wanted;
        self.next_lane = 1;
        Ok(Fraction::from_node(self.draws.lane(0)))
    }

    fn draw_batch(&self, beacons: Beacons<'_>, first: DrawId) -> Node<Lanes> {
        let mut epochs = [0; LANES];
        let mut gathered = Node::ZERO;
        for lane in 0..LANES {
            let epoch = self.guess.lane(first, lane).epoch;
            epochs[lane] = epoch;
            if let Ok(beacon) = beacons.get(epoch) {
                gathered.set_lane(lane, &beacon);
            }
        }
        hash::gap_draw_lanes(&self.positions, Lanes(epochs), &gathered)
    }
}
