//! The owner, who runs the schedule as the beacons arrive.

use std::{fmt, slice};

use vrf_primitives::secret;

use super::fraction::Fraction;
use super::gap::Gaps;
use super::schedule::Schedule;
use super::{Account, Beacons, PublicKey, Rate, Terms, Ticket};
use crate::chains::{Chains, Position};
use crate::sha256::Sha256;
use crate::{Error, Output, SLOTS, Seed, Slot, hash};

/// A lottery's chains, and the point that its schedule has reached.
///
/// The schedule depends only on the key and the beacons, so it is safe to lose and recompute.
pub struct SecretKey {
    public_key: PublicKey,
    chains: Chains,
    gaps: Gaps,
    schedule: Schedule,
    /// The draws of the position that was last in use.
    draws: Option<(Position, Sha256)>,
}

impl SecretKey {
    /// Derives a key, whose schedule starts at slot zero.
    pub fn generate(seed: Seed, terms: Terms, account: Account) -> Self {
        let chains = Chains::generate(seed, terms.shape().chains, terms.chain_length());
        Self {
            public_key: PublicKey {
                root: chains.root(),
                terms,
                account,
            },
            chains,
            gaps: Gaps::new(&terms),
            schedule: Schedule::at_window(terms, 0),
            draws: None,
        }
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// Moves the schedule to the start of the window that holds `slot`.
    pub fn seek_window(&mut self, slot: Slot) {
        let terms = self.public_key.terms;
        self.schedule = Schedule::at_window(terms, terms.window_of(slot.0));
    }

    /// Runs the schedule to its next candidate.
    ///
    /// It returns `None` when it runs out of slots or beacons, and a call with later beacons goes
    /// on from there. It fails if the beacons start after the epoch that the schedule has reached.
    ///
    /// The draws and gaps do not branch on secrets, but the schedule does. Timing can reveal how
    /// many candidates an epoch holds, and whether its last slot is one.
    pub fn next_candidate(&mut self, beacons: Beacons<'_>) -> Result<Option<Candidate>, Error> {
        while self.schedule.slot() < SLOTS && !beacons.end_before(self.schedule.epoch()) {
            let (position, epoch) = (self.schedule.position(), self.schedule.epoch());
            let beacon = beacons.get(epoch)?;
            let draws = self.draws(position);
            let u = Fraction::from_node(hash::gap_draw(&draws, epoch, &beacon));
            if let Some(slot) = self.schedule.advance(self.gaps.gap(u)) {
                let secret = self.chains.cached_secret(position);
                return Ok(Some(Candidate {
                    terms: self.public_key.terms,
                    slot,
                    output: Output(hash::value_draw(&draws, epoch, &beacon)),
                    ticket: Ticket(self.chains.open(position.chain, secret)),
                }));
            }
        }
        Ok(None)
    }

    fn draws(&mut self, position: Position) -> Sha256 {
        if let Some((cached, draws)) = self.draws {
            if cached == position {
                return draws;
            }
        }
        let secret = self.chains.cached_secret(position);
        let (root, account) = (self.public_key.root, self.public_key.account.node());
        let draws = hash::draws(&root, &account, position.chain, position.step, &secret);
        self.draws = Some((position, draws));
        draws
    }

    /// The chains erase their own secrets.
    fn erase(&mut self) {
        if let Some((_, draws)) = &mut self.draws {
            draws.erase();
        }
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.erase();
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// A slot whose value is below the cap. It is secret until its ticket or a later one is shown.
#[derive(Clone)]
pub struct Candidate {
    terms: Terms,
    slot: Slot,
    output: Output,
    ticket: Ticket,
}

impl Candidate {
    /// The candidate's slot.
    pub fn slot(&self) -> Slot {
        self.slot
    }

    /// Returns the output and the ticket if the slot wins at `rate`, and `None` if it loses.
    ///
    /// With output y, the slot's value is cap · y / 2^256. A rate above the cap is an error.
    pub fn claim(&self, rate: Rate) -> Result<Option<(Output, Ticket)>, Error> {
        if self.terms.threshold(rate)?.admits(self.output) {
            Ok(Some((self.output, self.ticket.clone())))
        } else {
            Ok(None)
        }
    }

    fn erase(&mut self) {
        secret::erase(slice::from_mut(&mut self.slot.0));
        secret::erase(&mut self.output.0.0);
        secret::erase(&mut self.ticket.0.secret.0);
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        self.erase();
    }
}

impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Candidate").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_and_candidate() -> (SecretKey, Candidate) {
        let seed = Seed::from_bytes(&[7; 32]);
        let mut key = SecretKey::generate(seed, Terms::ONE_BEACON, Account([1; 32]));
        let found = key.next_candidate(Beacons::starting_at(0, &[[2; 32]]));
        (key, found.unwrap().unwrap())
    }

    #[test]
    fn secret_key_is_erased() {
        let (mut key, _) = key_and_candidate();
        assert!(!key.draws.unwrap().1.is_erased());
        key.erase();
        assert!(key.draws.unwrap().1.is_erased());
    }

    #[test]
    fn candidate_is_erased() {
        let (_, mut candidate) = key_and_candidate();
        candidate.erase();
        assert_eq!(candidate.slot.0, 0);
        assert_eq!(candidate.output.0.0, [0; 8]);
        assert_eq!(candidate.ticket.0.secret.0, [0; 8]);
    }

    #[test]
    #[cfg_attr(not(unix), ignore = "reads /proc/self/mem, Linux only (cryptomania vendor patch)")]
    fn a_drop_erases() {
        let (key, candidate) = key_and_candidate();
        let [before, after] = crate::after_drop::bytes(key, |key| slice::from_ref(&key.draws));
        assert_ne!(before, after);
        assert!(crate::after_drop::zero(candidate, |c| &c.ticket.0.secret.0));
    }
}
