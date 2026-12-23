//! The lottery accepts exactly the owner's wins, and returns errors for bad input.

mod common;

use std::iter;

use common::assert_tamper_proof;
use table_vrf::lottery::{
    Account, Beacons, Candidate, PublicKey, Rate, SecretKey, Shape, Terms, Ticket,
};
use table_vrf::{Error, SLOTS, Seed, Slot};

const ACCOUNT: Account = Account([9; 32]);
const RECOMMENDED: [Terms; 3] = [
    Terms::ONE_BEACON,
    Terms::PER_SLOT_ONE_CHAIN,
    Terms::PER_SLOT_EIGHT_CHAINS,
];

/// A key whose schedule has been run to the end.
struct Game {
    terms: Terms,
    key: SecretKey,
    beacons: Vec<[u8; 32]>,
    candidates: Vec<Candidate>,
}

impl Game {
    fn play(terms: Terms) -> Self {
        let beacon = |epoch: u32| {
            let mut beacon = [0; 32];
            beacon[..4].copy_from_slice(&epoch.to_le_bytes());
            beacon
        };
        let beacons: Vec<_> = (0..SLOTS / terms.shape().epoch_slots).map(beacon).collect();
        let mut key = SecretKey::generate(Seed::from_bytes(&[3; 32]), terms, ACCOUNT);
        let candidates = candidates(&mut key, Beacons::starting_at(0, &beacons));
        Self {
            terms,
            key,
            beacons,
            candidates,
        }
    }

    fn beacons(&self) -> Beacons<'_> {
        Beacons::starting_at(0, &self.beacons)
    }

    fn ticket(&self, candidate: &Candidate) -> Ticket {
        candidate.claim(self.terms.cap()).unwrap().unwrap().1
    }
}

fn candidates(key: &mut SecretKey, beacons: Beacons<'_>) -> Vec<Candidate> {
    iter::from_fn(|| key.next_candidate(beacons).unwrap()).collect()
}

fn terms(
    [window_slots, epoch_slots, positions, chains]: [u32; 4],
    cap: Rate,
) -> Result<Terms, Error> {
    Terms::new(
        Shape {
            window_slots,
            epoch_slots,
            positions,
            chains,
        },
        cap,
    )
}

#[test]
fn tampering_is_rejected() {
    for terms in RECOMMENDED {
        let game = Game::play(terms);
        let verify = |key: &[u8], slot, ticket: &[u8]| {
            let key = PublicKey::from_bytes(key, terms, ACCOUNT)?;
            let ticket = Ticket::from_bytes(ticket, terms)?;
            key.verify(Slot::new(slot)?, terms.cap(), game.beacons(), &ticket)
        };
        let key = game.key.public_key().to_bytes();
        let last = game.candidates.len() - 1;
        for candidate in [0, last / 2, last].map(|i| &game.candidates[i]) {
            let ticket = game.ticket(candidate).to_bytes();
            assert_tamper_proof(&key, candidate.slot().index(), &ticket, verify);
        }
    }
}

/// Tries every ticket in every slot of the last two windows. The epochs lie on both sides of the
/// mean gap, and with three positions the windows run out.
#[test]
fn a_ticket_wins_only_its_own_slot() -> Result<(), Error> {
    let (cap, slots) = (Rate::new(1, 4)?, SLOTS - 128..SLOTS);
    for epoch_slots in [1, 2, 4, 16, 64] {
        for positions in [3, 24] {
            let game = Game::play(terms([64, epoch_slots, positions, 4096], cap)?);
            let key = game.key.public_key();
            for candidate in game
                .candidates
                .iter()
                .filter(|c| slots.contains(&c.slot().index()))
            {
                let ticket = game.ticket(candidate);
                for slot in slots.clone() {
                    let result = key.verify(Slot::new(slot)?, cap, game.beacons(), &ticket);
                    assert_eq!(result.is_ok(), slot == candidate.slot().index());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn a_window_has_at_most_m_candidates() -> Result<(), Error> {
    let cap = Rate::new(1, 20)?;
    for shape in RECOMMENDED.map(|terms| terms.shape()) {
        let game = Game::play(Terms::new(shape, cap)?);
        let all_positions = SLOTS / shape.window_slots * shape.positions;
        assert_eq!(game.candidates.len(), all_positions as usize);

        let (key, last) = (game.key.public_key(), game.candidates.last().unwrap());
        key.verify(last.slot(), cap, game.beacons(), &game.ticket(last))?;
    }
    Ok(())
}

#[test]
fn the_rate_thins_the_candidates() -> Result<(), Error> {
    let game = Game::play(Terms::PER_SLOT_EIGHT_CHAINS);
    let key = game.key.public_key();
    let (zero, half, excessive) = (Rate::new(0, 1)?, Rate::new(1, 2000)?, Rate::new(1, 999)?);
    for candidate in &game.candidates {
        let ticket = game.ticket(candidate);
        let verify = |rate| key.verify(candidate.slot(), rate, game.beacons(), &ticket);
        let in_lower_half = verify(game.terms.cap())?.to_bytes()[0] < 128;

        assert_eq!(verify(half).is_ok(), in_lower_half);
        assert_eq!(candidate.claim(half)?.is_some(), in_lower_half);
        assert_eq!(verify(zero), Err(Error::LosingTicket));
        assert_eq!(candidate.claim(zero), Ok(None));
        assert_eq!(verify(excessive), Err(Error::RateAboveCap));
        assert_eq!(candidate.claim(excessive), Err(Error::RateAboveCap));
    }
    Ok(())
}

#[test]
fn a_ticket_is_tied_to_its_account_and_beacon() -> Result<(), Error> {
    for terms in RECOMMENDED {
        let mut game = Game::play(terms);
        let (key, candidate) = (game.key.public_key(), &game.candidates[500]);
        let (slot, ticket) = (candidate.slot(), game.ticket(candidate));

        let other = PublicKey::from_bytes(&key.to_bytes(), terms, Account([8; 32]))?;
        let result = other.verify(slot, terms.cap(), game.beacons(), &ticket);
        assert_eq!(result, Err(Error::NotScheduled));

        game.beacons[(slot.index() / terms.shape().epoch_slots) as usize][31] ^= 1;
        let result = key.verify(slot, terms.cap(), game.beacons(), &ticket);
        assert_eq!(result, Err(Error::NotScheduled));
    }
    Ok(())
}

/// Otherwise an unbalanced tree could give one chain two heads, at different depths.
#[test]
fn a_ticket_must_have_the_registered_height() -> Result<(), Error> {
    let game = Game::play(Terms::PER_SLOT_ONE_CHAIN);
    let (root, cap) = (game.key.public_key().to_bytes(), game.terms.cap());
    let taller = PublicKey::from_bytes(&root, terms([8192, 1, 24, 2], cap)?, ACCOUNT)?;
    let first = &game.candidates[0];
    let result = taller.verify(first.slot(), cap, game.beacons(), &game.ticket(first));
    assert_eq!(result, Err(Error::InvalidProof));
    Ok(())
}

#[test]
fn the_verifier_needs_just_the_beacons_of_the_window_so_far() {
    let game = Game::play(Terms::PER_SLOT_EIGHT_CHAINS);
    let (key, candidate) = (game.key.public_key(), &game.candidates[500]);
    let (cap, ticket) = (game.terms.cap(), game.ticket(candidate));
    let verify = |first: u32, last: u32| {
        let beacons = Beacons::starting_at(first, &game.beacons[first as usize..=last as usize]);
        key.verify(candidate.slot(), cap, beacons, &ticket)
    };
    let slot = candidate.slot().index();
    let start = slot - slot % game.terms.shape().window_slots;

    verify(start, slot).unwrap();
    assert_eq!(verify(start + 1, slot), Err(Error::MissingBeacon));
    assert_eq!(verify(start, slot - 1), Err(Error::MissingBeacon));
}

#[test]
fn the_owner_can_resume_and_take_one_beacon_at_a_time() -> Result<(), Error> {
    let mut game = Game::play(Terms::PER_SLOT_EIGHT_CHAINS);
    let start = SLOTS / 2;
    game.key.seek_window(Slot::new(start + 5)?);

    let late = Beacons::starting_at(start + 1, &game.beacons[start as usize + 1..]);
    assert_eq!(
        game.key.next_candidate(late).unwrap_err(),
        Error::MissingBeacon
    );

    let mut resumed = Vec::new();
    for epoch in start..SLOTS {
        let beacon = [game.beacons[epoch as usize]];
        resumed.extend(candidates(
            &mut game.key,
            Beacons::starting_at(epoch, &beacon),
        ));
    }
    let summary = |candidate: &Candidate| (candidate.slot(), game.ticket(candidate));
    let expected = game.candidates.iter().filter(|c| c.slot().index() >= start);
    assert!(resumed.iter().map(summary).eq(expected.map(summary)));
    Ok(())
}

/// The first windows of two chains start at the same step, so a cache must tell the chains apart.
#[test]
fn seeking_to_another_chain_renews_the_draws() -> Result<(), Error> {
    let mut game = Game::play(Terms::PER_SLOT_EIGHT_CHAINS);
    let no_candidate = (0..8)
        .map(|chain| chain * (SLOTS / 8))
        .find(|&start| game.candidates.iter().all(|c| c.slot().index() != start))
        .unwrap();
    for start in (0..8).map(|chain| chain * (SLOTS / 8)) {
        game.key.seek_window(Slot::new(no_candidate)?);
        let beacon = [game.beacons[no_candidate as usize]];
        let one = Beacons::starting_at(no_candidate, &beacon);
        assert!(game.key.next_candidate(one)?.is_none());

        game.key.seek_window(Slot::new(start)?);
        let all = Beacons::starting_at(0, &game.beacons);
        let next = game.key.next_candidate(all)?.unwrap();
        let expected = game.candidates.iter().find(|c| c.slot().index() >= start);
        assert_eq!(next.slot(), expected.unwrap().slot());
    }
    Ok(())
}

/// Windows of one slot, on one chain and on a chain each, and one window with a position for each
/// slot. At this cap all slots are candidates, so the first and last positions of the key are used.
#[test]
fn the_extreme_terms_work() -> Result<(), Error> {
    let cap = Rate::new(u32::MAX - 1, u32::MAX)?;
    let epochs = vec![[4; 32]; SLOTS as usize];
    let beacons = Beacons::starting_at(0, &epochs);
    for shape in [[1, 1, 1, 1], [1, 1, 1, SLOTS], [SLOTS, SLOTS, SLOTS, 1]] {
        let mut key = SecretKey::generate(Seed::from_bytes(&[3; 32]), terms(shape, cap)?, ACCOUNT);
        let public_key = key.public_key();
        for index in 0..SLOTS {
            let candidate = key.next_candidate(beacons)?.unwrap();
            assert_eq!(candidate.slot().index(), index);
            if [0, 1, SLOTS - 2, SLOTS - 1].contains(&index) {
                let (output, ticket) = candidate.claim(cap)?.unwrap();
                let verify = |slot| public_key.verify(Slot::new(slot)?, cap, beacons, &ticket);
                assert_eq!(verify(index), Ok(output));
                verify(index ^ 1).unwrap_err();
            }
        }
        assert!(key.next_candidate(beacons)?.is_none());
    }
    let rare = Game::play(terms([4096, 1, 16, 8], Rate::new(1, u32::MAX)?)?);
    assert!(rare.candidates.is_empty());
    Ok(())
}

/// With a chain for each slot, verification is short enough to try the honest ticket of each slot.
#[test]
fn a_losing_ticket_is_refused_in_every_slot() -> Result<(), Error> {
    let (cap, zero) = (Rate::new(u32::MAX - 1, u32::MAX)?, Rate::new(0, 1)?);
    let terms = terms([1, 1, 1, SLOTS], cap)?;
    let epochs = vec![[4; 32]; SLOTS as usize];
    let beacons = Beacons::starting_at(0, &epochs);
    let mut key = SecretKey::generate(Seed::from_bytes(&[3; 32]), terms, ACCOUNT);
    let public_key = key.public_key();
    for _ in 0..SLOTS {
        let candidate = key.next_candidate(beacons)?.unwrap();
        let ticket = candidate.claim(cap)?.unwrap().1;
        let result = public_key.verify(candidate.slot(), zero, beacons, &ticket);
        assert_eq!(result, Err(Error::LosingTicket));
    }
    Ok(())
}

#[test]
fn beacons_out_of_range_are_missing() {
    let mut game = Game::play(Terms::ONE_BEACON);
    let (key, first) = (game.key.public_key(), &game.candidates[0]);
    let (slot, ticket) = (first.slot(), game.ticket(first));
    game.key.seek_window(slot);
    for first_epoch in [1, u32::MAX - 1, u32::MAX] {
        let beacons = Beacons::starting_at(first_epoch, &[[0; 32]; 3]);
        let result = key.verify(slot, game.terms.cap(), beacons, &ticket);
        assert_eq!(result, Err(Error::MissingBeacon));
        let next = game.key.next_candidate(beacons);
        assert_eq!(next.unwrap_err(), Error::MissingBeacon);
    }
    let none = Beacons::starting_at(0, &[]);
    let result = key.verify(slot, game.terms.cap(), none, &ticket);
    assert_eq!(result, Err(Error::MissingBeacon));
    assert!(game.key.next_candidate(none).unwrap().is_none());
}

#[test]
fn malformed_rates_and_terms_are_rejected() -> Result<(), Error> {
    for (numerator, denominator) in [(0, 0), (1, 0), (3, 2)] {
        assert_eq!(Rate::new(numerator, denominator), Err(Error::InvalidRate));
    }

    let (valid, cap) = ([4096, 1, 16, 8], Rate::new(1, 1000)?);
    let is_rejected = |shape, cap| matches!(terms(shape, cap), Err(Error::InvalidTerms(_)));
    assert!(is_rejected(valid, Rate::new(0, 1)?));
    assert!(is_rejected(valid, Rate::new(1, 1)?));
    for field in 0..valid.len() {
        for value in [0, 4097, 2 * SLOTS, u32::MAX] {
            let mut shape = valid;
            shape[field] = value;
            assert!(is_rejected(shape, cap));
        }
    }
    assert!(is_rejected([4096, 1, 16, 512], cap));
    for terms in RECOMMENDED {
        assert_eq!(Terms::new(terms.shape(), terms.cap()), Ok(terms));
    }
    Ok(())
}
