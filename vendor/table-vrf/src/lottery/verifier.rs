//! The verifier, which keeps nothing between calls and runs in variable time.

use super::gap::Gaps;
use super::lookahead::Lookahead;
use super::schedule::Schedule;
use super::{Account, Beacons, Rate, Terms};
use crate::chains::{Opening, Position};
use crate::node::{Node, read_words};
use crate::{Error, Output, Slot, error, hash};

/// A key as registered: its root, its terms and its account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub(super) root: Node,
    pub(super) terms: Terms,
    pub(super) account: Account,
}

impl PublicKey {
    /// The encoded size.
    pub const BYTES: usize = Node::BYTES;

    /// Decodes a key.
    ///
    /// The bytes bind neither the terms nor the account, so these **must be the ones that were
    /// registered before the beacons**. An owner who could choose them later could aim its wins.
    pub fn from_bytes(bytes: &[u8], terms: Terms, account: Account) -> Result<Self, Error> {
        error::check_length(bytes, Self::BYTES)?;
        Ok(Self {
            root: Node(read_words(bytes, 0)),
            terms,
            account,
        })
    }

    /// Encodes the root alone.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        self.root.to_bytes()
    }

    /// Checks that `ticket` wins `slot` at `rate`, and returns its output.
    ///
    /// The beacons must cover the epochs from the start of the slot's window up to the slot. No
    /// other beacon affects the result.
    pub fn verify(
        &self,
        slot: Slot,
        rate: Rate,
        beacons: Beacons<'_>,
        ticket: &Ticket,
    ) -> Result<Output, Error> {
        let threshold = self.terms.threshold(rate)?;
        let (window, epoch) = (self.terms.window_of(slot.0), self.terms.epoch_of(slot.0));
        let beacon = beacons.get(epoch)?;

        let secrets = self.opened_secrets(window, ticket)?;
        self.replay(slot, &secrets, beacons)?;

        let Position { chain, step } = self.terms.position(window, secrets.len() as u32 - 1);
        let account = self.account.node();
        let draws = hash::draws(&self.root, &account, chain, step, &ticket.0.secret);
        let output = Output(hash::value_draw(&draws, epoch, &beacon));
        if !threshold.admits(output) {
            return Err(Error::LosingTicket);
        }
        Ok(output)
    }

    /// Hashes the ticket until it opens, which finds its position. Returns the window's secrets
    /// from its first position up to that one.
    fn opened_secrets(&self, window: u32, ticket: &Ticket) -> Result<Vec<Node>, Error> {
        // The ticket may have been decoded under other terms.
        if ticket.0.path.height() != self.terms.tree_height() {
            return Err(Error::InvalidProof);
        }
        let first = self.terms.position(window, 0);
        let positions = self.terms.shape().positions;

        // If the window has n earlier positions, the head is `first.step + n` hashes away.
        let mut walked = Vec::new();
        let mut x = ticket.0.secret;
        for hashes in 0..first.step + positions {
            if hashes >= first.step && ticket.0.path.climb(first.chain, x) == self.root {
                return Ok(reversed(&walked, (hashes - first.step) as usize + 1));
            }
            if hashes < positions {
                walked.push(x);
            }
            x = hash::step(&x);
        }
        Err(Error::InvalidProof)
    }

    /// Checks that the window's schedule spends the last of `secrets` in `slot`.
    fn replay(&self, slot: Slot, secrets: &[Node], beacons: Beacons<'_>) -> Result<(), Error> {
        let gaps = Gaps::new(&self.terms);
        let mut schedule = Schedule::at_window(self.terms, self.terms.window_of(slot.0));
        let mut lookahead = Lookahead::new(self, secrets, &schedule);

        while schedule.slot() <= slot.0 {
            let is_last_secret = schedule.spent() as usize == secrets.len() - 1;
            let u = lookahead.next_draw(self, secrets, beacons, &schedule)?;
            if let Some(candidate) = schedule.advance(gaps.gap_vartime(u)) {
                if is_last_secret {
                    return if candidate.0 == slot.0 {
                        Ok(())
                    } else {
                        Err(Error::NotScheduled)
                    };
                }
            }
        }
        Err(Error::NotScheduled)
    }
}

/// The first `count` nodes, in reverse order.
fn reversed(nodes: &[Node], count: usize) -> Vec<Node> {
    let mut reversed = Vec::with_capacity(count);
    for i in 0..count {
        reversed.push(nodes[count - 1 - i]);
    }
    reversed
}

/// A winning position's secret, and the siblings of its chain's head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket(pub(super) Opening);

impl Ticket {
    /// Decodes a ticket. Only a length other than [`Terms::ticket_bytes`] is an error.
    pub fn from_bytes(bytes: &[u8], terms: Terms) -> Result<Self, Error> {
        Ok(Self(Opening::read(bytes, terms.tree_height())?))
    }

    /// Encodes the secret, and then the siblings from the head upwards.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0; Opening::size(self.0.path.height())];
        self.0.write(&mut bytes);
        bytes
    }
}
