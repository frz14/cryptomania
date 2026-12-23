//! Each call with a limit on sizes panics beyond it, by its own check.

use vrf_primitives::aes::{Block, aes128};
use vrf_primitives::ascon::{State, round_constant};
use vrf_primitives::keccak8::Xof8;

#[test]
#[should_panic(expected = "assertion failed: len < 8")]
fn a_last_word_of_eight_bytes() {
    Xof8::shake128().finish_with(&[0; 8], 8);
}

#[test]
#[should_panic(expected = "assertion failed: N <= PARALLEL_BLOCKS")]
fn nine_blocks_in_parallel() {
    aes128(0_u128).encrypt_parallel([0; 9]);
}

#[test]
#[should_panic(expected = "assertion failed: blocks.len() <= PARALLEL_BLOCKS")]
fn a_round_on_nine_blocks() {
    u128::round(&mut [0; 9], 0);
}

#[test]
#[should_panic(expected = "assertion failed: blocks.len() <= PARALLEL_BLOCKS")]
fn a_last_round_on_nine_blocks() {
    u128::last_round(&mut [0; 9], 0);
}

#[test]
#[should_panic(expected = "assertion failed: round < ROUNDS")]
fn the_constant_of_round_12() {
    round_constant(12);
}

#[test]
#[should_panic(expected = "assertion failed: round < ROUNDS")]
fn adding_the_constant_of_round_12() {
    State([0_u64; 5]).add_constant(12);
}

#[test]
#[should_panic(expected = "assertion failed: end <= ROUNDS")]
fn forwards_to_round_13() {
    let _ = State([0_u64; 5]).forwards(0, 13);
}

#[test]
#[should_panic(expected = "assertion failed: end <= ROUNDS")]
fn backwards_from_round_13() {
    let _ = State([0_u64; 5]).backwards(0, 13);
}
