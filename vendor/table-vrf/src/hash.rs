//! Every use of the design's hash H.
//!
//! ```text
//! salt      = H(1, seed), cut to 16 bytes
//! x(c, L)   = H(2, seed, c), cut to 16 bytes in a Merkle table
//! x(c, j-1) = H(3, x(c, j))
//! leaf      = H(4, salt, c, x)
//! parent    = H(5, left, right)
//! output    = H(6, pk, c, j, x(c, j), length, message)
//! ```
//!
//! H is SHA-256. Integers are big-endian and have four bytes, except that the message's length
//! has eight. Without that length, one output would give others by length extension.
//!
//! A lottery's draw is an output on the 84-byte message
//!
//! ```text
//! account (32) || zeros (12) || purpose (4) || epoch (4) || beacon (32)
//! ```
//!
//! The zeros end the output hash's second block, so each further draw at one position costs one
//! compression.
//!
//! Each input is written once, for any [`Word`]. The functions that the rest of the crate calls
//! fix the word, and those that end in `_lanes` hash sixteen inputs.

use crate::node::{Half, Lanes, Node};
use crate::sha256::{Sha256, Word, split_u64};

const SALT: u32 = 1;
const SECRET: u32 = 2;
const STEP: u32 = 3;
const LEAF: u32 = 4;
const PARENT: u32 = 5;
const OUTPUT: u32 = 6;

const DRAW_BYTES: u64 = 84;

#[inline(always)]
fn begin<W: Word>(label: u32) -> Sha256<W> {
    let mut hasher = Sha256::new();
    hasher.push(W::splat(label));
    hasher
}

fn first_half<W: Copy>(words: [W; 8]) -> Half<W> {
    [words[0], words[1], words[2], words[3]]
}

/// The salt of a Merkle table.
pub fn salt(seed: &Node) -> Half {
    let mut hasher = begin(SALT);
    hasher.absorb(&seed.0);
    first_half(hasher.finish())
}

fn any_chain_end<W: Word>(seed: &Node, chain: W) -> Node<W> {
    let mut hasher = begin(SECRET);
    hasher.absorb_shared(&seed.0);
    hasher.push(chain);
    Node(hasher.finish())
}

/// The last secret x(c, L) of a chain.
pub fn chain_end(seed: &Node, chain: u32) -> Node {
    any_chain_end(seed, chain)
}

pub fn chain_end_lanes(seed: &Node, chains: Lanes) -> Node<Lanes> {
    any_chain_end(seed, chains)
}

/// The secret of a slot in a Merkle table.
pub fn table_secret(seed: &Node, slot: u32) -> Half {
    first_half(any_chain_end(seed, slot).0)
}

pub fn table_secret_lanes(seed: &Node, slots: Lanes) -> Half<Lanes> {
    first_half(any_chain_end(seed, slots).0)
}

fn any_step<W: Word>(secret: &Node<W>) -> Node<W> {
    let mut hasher = begin(STEP);
    hasher.absorb(&secret.0);
    Node(hasher.finish())
}

/// One step towards a chain's head, from x(c, j) to x(c, j − 1).
pub fn step(secret: &Node) -> Node {
    any_step(secret)
}

pub fn step_lanes(secrets: &Node<Lanes>) -> Node<Lanes> {
    any_step(secrets)
}

fn any_leaf<W: Word>(salt: &Half, slot: W, secret: &Half<W>) -> Node<W> {
    let mut hasher = begin(LEAF);
    hasher.absorb_shared(salt);
    hasher.push(slot);
    hasher.absorb(secret);
    Node(hasher.finish())
}

/// A Merkle table's leaf. The salt and the slot make each guess at a short secret test one target.
pub fn leaf(salt: &Half, slot: u32, secret: &Half) -> Node {
    any_leaf(salt, slot, secret)
}

pub fn leaf_lanes(salt: &Half, slots: Lanes, secrets: &Half<Lanes>) -> Node<Lanes> {
    any_leaf(salt, slots, secrets)
}

fn any_parent<W: Word>(left: &Node<W>, right: &Node<W>) -> Node<W> {
    let mut hasher = begin(PARENT);
    hasher.absorb(&left.0);
    hasher.absorb(&right.0);
    Node(hasher.finish())
}

/// An inner node of a Merkle tree.
pub fn parent(left: &Node, right: &Node) -> Node {
    any_parent(left, right)
}

pub fn parent_lanes(left: &Node<Lanes>, right: &Node<Lanes>) -> Node<Lanes> {
    any_parent(left, right)
}

/// A Merkle table's output. Slot c is position (c, 1), the only step of a chain of length one.
///
/// Hashing the public key stops an owner who knows the messages from grinding each leaf alone.
pub fn table_output(salt: &Half, root: &Node, slot: u32, secret: &Half, message: &[u8]) -> Node {
    let mut hasher = begin(OUTPUT);
    hasher.absorb(salt);
    hasher.absorb(&root.0);
    hasher.push(slot);
    hasher.push(1);
    hasher.absorb(secret);
    hasher.absorb(&split_u64(message.len() as u64));
    Node(hasher.finish_with(message))
}

/// The output hash of position (`chain`, `step`), ready for a message of `length` bytes.
#[inline(always)]
fn begin_chain_output<W: Word>(
    root: &Node,
    chain: u32,
    step: W,
    secret: &Node<W>,
    length: u64,
) -> Sha256<W> {
    let mut hasher = begin(OUTPUT);
    hasher.absorb_shared(&root.0);
    hasher.push(W::splat(chain));
    hasher.push(step);
    hasher.absorb(&secret.0);
    hasher.absorb_shared(&split_u64(length));
    hasher
}

/// A chain tree's output.
pub fn chain_output(root: &Node, chain: u32, step: u32, secret: &Node, message: &[u8]) -> Node {
    let hasher = begin_chain_output(root, chain, step, secret, message.len() as u64);
    Node(hasher.finish_with(message))
}

fn any_draws<W: Word>(
    root: &Node,
    account: &Node,
    chain: u32,
    step: W,
    secret: &Node<W>,
) -> Sha256<W> {
    let mut hasher = begin_chain_output(root, chain, step, secret, DRAW_BYTES);
    hasher.absorb_shared(&account.0);
    hasher.absorb_shared(&[0; 3]);
    hasher
}

/// The part of the hash that all draws of one position share.
pub fn draws(root: &Node, account: &Node, chain: u32, step: u32, secret: &Node) -> Sha256 {
    any_draws(root, account, chain, step, secret)
}

pub fn draws_lanes(
    root: &Node,
    account: &Node,
    chain: u32,
    steps: Lanes,
    secrets: &Node<Lanes>,
) -> Sha256<Lanes> {
    any_draws(root, account, chain, steps, secrets)
}

fn any_draw<W: Word>(draws: &Sha256<W>, value: bool, epoch: W, beacon: &Node<W>) -> Node<W> {
    let mut hasher = *draws;
    hasher.push(W::splat(value as u32));
    hasher.push(epoch);
    hasher.absorb(&beacon.0);
    Node(hasher.finish())
}

/// The draw that decides a gap. Its purpose is 0.
pub fn gap_draw(draws: &Sha256, epoch: u32, beacon: &Node) -> Node {
    any_draw(draws, false, epoch, beacon)
}

pub fn gap_draw_lanes(draws: &Sha256<Lanes>, epochs: Lanes, beacons: &Node<Lanes>) -> Node<Lanes> {
    any_draw(draws, false, epochs, beacons)
}

/// The draw that is a candidate's output. Its purpose is 1.
pub fn value_draw(draws: &Sha256, epoch: u32, beacon: &Node) -> Node {
    any_draw(draws, true, epoch, beacon)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hashes a message of 2^32 + 5 bytes, where slices can be that long. Its zeros take no memory.
    /// The expected digests come from Python's `hashlib`.
    #[track_caller]
    fn assert_long_output(output: impl Fn(&[u8]) -> Node, expected: &str) {
        let Ok(length) = usize::try_from((1u64 << 32) + 5) else {
            return;
        };
        let mut message = vec![0; length];
        message[length - 1] = 1;
        assert_eq!(format!("{:?}", output(&message)), expected);
    }

    #[test]
    fn a_table_output_reads_lengths_above_32_bits() {
        assert_long_output(
            |message| table_output(&[1; 4], &Node([2; 8]), 3, &[4; 4], message),
            "9442dac4012097e2507cd2609fb93de23db7fb56759df8d77e79b6d2554892fa",
        );
    }

    #[test]
    fn a_chain_output_reads_lengths_above_32_bits() {
        assert_long_output(
            |message| chain_output(&Node([2; 8]), 3, 5, &Node([4; 8]), message),
            "bcf25f40497b757cb1cedfb7f77a8b3eca61242ce5f28cf54ddd3ebf29ce4b56",
        );
    }
}
