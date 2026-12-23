//! The adapter of code/taint/run.py.

use crate::chain_tree::{self, Layout};
use crate::lottery::{self, Account, Beacons, Rate, Terms};
use crate::mark::*;
use crate::node::Lanes;
use crate::sha256::Word;
use crate::{Seed, Slot, operations, plant, table};
use std::array::from_fn;
use std::hint::black_box;

fn seed(inputs: &[u8]) -> Seed {
    Seed::from_bytes(&take(inputs, 0))
}
fn slots() -> [Slot; 3] {
    [0, 1234, 999_999].map(|slot| Slot::new(slot).unwrap())
}
fn chain(inputs: &[u8], layout: Layout) -> Vec<u8> {
    let mut key = chain_tree::SecretKey::generate(seed(inputs), layout);
    slots().map(|slot| black_box((key.evaluate(slot, b"message"), key.prove(slot).to_bytes())).0.to_bytes()).concat()
}
fn lottery(inputs: &[u8], terms: Terms) -> Vec<u8> {
    let beacons = vec![[2; 32]; 20_000];
    let mut key = lottery::SecretKey::generate(seed(inputs), terms, Account([1; 32]));
    while let Some(candidate) = key.next_candidate(Beacons::starting_at(0, &beacons)).unwrap() {
        if let Some((output, ticket)) = candidate.claim(Rate::new(1, 2000).unwrap()).unwrap() {
            black_box((output.to_bytes(), ticket.to_bytes()));
        }
    }
    key.public_key().to_bytes().to_vec()
}

fn table(inputs: &[u8]) -> Vec<u8> {
    let key = table::SecretKey::generate(seed(inputs));
    let outputs = slots().map(|slot| black_box((key.evaluate(slot, b"message"), key.prove(slot).to_bytes())).0.to_bytes());
    [&outputs[0][..16], &key.public_key().to_bytes()].concat()
}
fn chain_consecutive(inputs: &[u8]) -> Vec<u8> {
    chain(inputs, Layout::Consecutive)
}
fn chain_interleaved(inputs: &[u8]) -> Vec<u8> {
    chain(inputs, Layout::Interleaved)
}
fn lottery_one_beacon(inputs: &[u8]) -> Vec<u8> {
    lottery(inputs, Terms::ONE_BEACON)
}
fn lottery_one_chain(inputs: &[u8]) -> Vec<u8> {
    lottery(inputs, Terms::PER_SLOT_ONE_CHAIN)
}
fn lottery_eight_chains(inputs: &[u8]) -> Vec<u8> {
    lottery(inputs, Terms::PER_SLOT_EIGHT_CHAINS)
}
fn lanes(inputs: &[u8]) -> Vec<u8> {
    let word = |i: usize| Lanes(from_fn(|j| u32::from_le_bytes(take(inputs, 64 * i + 4 * j))));
    let mut state = from_fn(word);
    Lanes::compress(&mut state, &from_fn(|i| word(8 + i)));
    state[0].0.map(u32::to_le_bytes).concat()
}
fn leak_values(inputs: &[u8]) -> Vec<u8> {
    let bytes = table(inputs);
    plant!(index, after_one_hash, bytes[0]);
    plant!(index, after_sixteen_hashes, bytes[63]);
    bytes
}
fn leak_lanes(inputs: &[u8]) -> Vec<u8> {
    plant!(index, after_lanes, lanes(inputs)[0]);
    lanes(inputs)
}
use lottery_one_beacon as leak_barrier;

operations! {
    table "Seed:32",
    chain_consecutive "Seed:32",
    chain_interleaved "Seed:32",
    lottery_one_beacon "Seed:32",
    lottery_one_chain "Seed:32",
    lottery_eight_chains "Seed:32",
    lanes "Words:1536",
    leak_values "Seed:32",
    leak_lanes "Words:1536",
    leak_barrier "Seed:32",
}
