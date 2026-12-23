//! Byte-for-byte agreement with the C prototype, whose output is in `tests/data`.
//!
//! These are unit tests because the C derives its beacons with SHA-256, which is private here.
//! The vectors for gaps are checked in `lottery::gap`.

use std::iter;
use std::str::SplitWhitespace;

use crate::chain_tree::{self, Layout};
use crate::lottery::{self, Account, Beacons, Rate, Shape, Terms, Ticket};
use crate::node::Node;
use crate::sha256::Sha256;
use crate::{Error, SLOTS, Seed, Slot, table};

const TREES: &str = include_str!("../tests/data/trees.txt");
const LOTTERIES: &str = include_str!("../tests/data/lotteries.txt");

/// A record's fields, each of which is a decimal number, or an `x` followed by hexadecimal.
struct Fields<'a>(SplitWhitespace<'a>);

impl Fields<'_> {
    fn number(&mut self) -> u32 {
        self.0.next().unwrap().parse().unwrap()
    }

    fn bytes(&mut self) -> Vec<u8> {
        let hex = self.0.next().unwrap().strip_prefix('x').unwrap();
        let byte = |i| u8::from_str_radix(&hex[i..][..2], 16).unwrap();
        (0..hex.len()).step_by(2).map(byte).collect()
    }

    fn array(&mut self) -> [u8; 32] {
        self.bytes().try_into().unwrap()
    }
}

/// Splits a file into keys, each with the records of its proofs.
fn keys<'a>(file: &'a str, key_tag: &str, proof_tag: &str) -> Vec<(Fields<'a>, Vec<Fields<'a>>)> {
    let sections = file.split(key_tag).skip(1).map(|section| {
        let mut records = section
            .split(proof_tag)
            .map(|record| Fields(record.split_whitespace()));
        let key = records.next().unwrap();
        let proofs: Vec<_> = records.collect();
        assert!(!proofs.is_empty());
        (key, proofs)
    });
    sections.collect()
}

#[test]
fn table_matches_the_c() -> Result<(), Error> {
    let (mut header, openings) = keys(TREES, "tree", "open").remove(0);
    assert_eq!((header.number(), header.number()), (1, 0));
    let key = table::SecretKey::generate(Seed::from_bytes(&header.array()));
    let public_key = header.bytes();
    assert_eq!(public_key, key.public_key().to_bytes());
    let public_key = table::PublicKey::from_bytes(&public_key)?;

    for mut fields in openings {
        let slot = Slot::new(fields.number())?;
        let (message, output, proof) = (fields.bytes(), fields.array(), fields.bytes());
        assert_eq!(output, key.evaluate(slot, &message).to_bytes());
        assert_eq!(proof, key.prove(slot).to_bytes());
        let verified = public_key.verify(slot, &message, &table::Proof::from_bytes(&proof)?)?;
        assert_eq!(output, verified.to_bytes());
    }
    Ok(())
}

#[test]
fn chain_tree_matches_the_c() -> Result<(), Error> {
    let mut layouts = Vec::new();
    for (mut header, openings) in keys(TREES, "tree", "open").split_off(1) {
        assert_eq!(header.number(), 1024);
        let layout = [Layout::Consecutive, Layout::Interleaved][header.number() as usize];
        layouts.push(layout);
        let mut key = chain_tree::SecretKey::generate(Seed::from_bytes(&header.array()), layout);
        let public_key = header.bytes();
        assert_eq!(public_key, key.public_key().to_bytes());
        let public_key = chain_tree::PublicKey::from_bytes(&public_key, layout)?;

        for mut fields in openings {
            let slot = Slot::new(fields.number())?;
            let (message, output, proof) = (fields.bytes(), fields.array(), fields.bytes());
            assert_eq!(output, key.evaluate(slot, &message).to_bytes());
            assert_eq!(proof, key.prove(slot).to_bytes());
            let proof = chain_tree::Proof::from_bytes(&proof)?;
            let verified = public_key.verify(slot, &message, &proof)?;
            assert_eq!(output, verified.to_bytes());
        }
    }
    assert_eq!(layouts, [Layout::Consecutive, Layout::Interleaved]);
    Ok(())
}

#[test]
fn lottery_matches_the_c() -> Result<(), Error> {
    let cap = Rate::new(1, 1000)?;
    let mut covered = Vec::new();
    for (mut header, wins) in keys(LOTTERIES, "lottery", "win") {
        let shape = Shape {
            window_slots: header.number(),
            positions: header.number(),
            epoch_slots: header.number(),
            chains: header.number(),
        };
        let terms = Terms::new(shape, cap)?;
        covered.push(terms);
        let (count, seed) = (header.number(), Seed::from_bytes(&header.array()));
        let (public_key, account) = (header.array(), Account(header.array()));

        let mut key = lottery::SecretKey::generate(seed, terms, account);
        assert_eq!(public_key, key.public_key().to_bytes());
        let public_key = lottery::PublicKey::from_bytes(&public_key, terms, account)?;

        let beacon = |epoch: u32| {
            let mut hasher = Sha256::<u32>::new();
            hasher.absorb(&[epoch]);
            Node(hasher.finish_with(&account.0)).to_bytes()
        };
        let beacons: Vec<_> = (0..SLOTS / shape.epoch_slots).map(beacon).collect();
        let beacons = Beacons::starting_at(0, &beacons);
        let candidates: Vec<_> = iter::from_fn(|| key.next_candidate(beacons).unwrap()).collect();
        assert_eq!(count as usize, candidates.len());

        for mut fields in wins {
            let slot = Slot::new(fields.number())?;
            let (output, ticket) = (fields.array(), fields.bytes());
            let candidate = candidates.iter().find(|c| c.slot() == slot).unwrap();
            let (our_output, our_ticket) = candidate.claim(cap)?.unwrap();
            assert_eq!(output, our_output.to_bytes());
            assert_eq!(ticket, our_ticket.to_bytes());
            let ticket = Ticket::from_bytes(&ticket, terms)?;
            let verified = public_key.verify(slot, cap, beacons, &ticket)?;
            assert_eq!(output, verified.to_bytes());
        }
    }
    assert!(covered.contains(&Terms::ONE_BEACON));
    assert!(covered.contains(&Terms::PER_SLOT_ONE_CHAIN));
    assert!(covered.contains(&Terms::PER_SLOT_EIGHT_CHAINS));
    Ok(())
}
