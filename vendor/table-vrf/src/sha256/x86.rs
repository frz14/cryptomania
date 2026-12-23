//! Compiles [`compress`] for newer x86-64 processors, and chooses a version at run time.
//!
//! This module holds all of the crate's `unsafe`. It uses no intrinsics.

#![allow(unsafe_code)]

use super::compress;
use crate::node::Lanes;

pub fn single(state: &mut [u32; 8], block: &[u32; 16]) {
    // SAFETY: the flag comes from the processor.
    unsafe { single_with(is_x86_feature_detected!("bmi2"), state, block) }
}

pub fn lanes(state: &mut [Lanes; 8], block: &[Lanes; 16]) {
    let avx512 = is_x86_feature_detected!("avx512f");
    let avx2 = is_x86_feature_detected!("avx2");
    // SAFETY: the flags come from the processor.
    unsafe { lanes_with(avx512, avx2, state, block) }
}

/// # Safety
///
/// If `bmi2` is set, the processor must have BMI2.
#[inline(always)]
unsafe fn single_with(bmi2: bool, state: &mut [u32; 8], block: &[u32; 16]) {
    if bmi2 {
        // SAFETY: the caller's promise.
        unsafe { single_bmi2(state, block) }
    } else {
        compress::single(state, block);
    }
}

/// # Safety
///
/// The processor must have each feature whose flag is set.
#[inline(always)]
unsafe fn lanes_with(avx512: bool, avx2: bool, state: &mut [Lanes; 8], block: &[Lanes; 16]) {
    if avx512 {
        // SAFETY: the caller's promise.
        unsafe { lanes_avx512(state, block) }
    } else if avx2 {
        // SAFETY: the caller's promise.
        unsafe { lanes_avx2(state, block) }
    } else {
        compress::lanes(state, block);
    }
}

#[target_feature(enable = "bmi2")]
fn single_bmi2(state: &mut [u32; 8], block: &[u32; 16]) {
    compress::single(state, block);
}

#[target_feature(enable = "avx2")]
fn lanes_avx2(state: &mut [Lanes; 8], block: &[Lanes; 16]) {
    compress::lanes(state, block);
}

#[target_feature(enable = "avx512f")]
fn lanes_avx512(state: &mut [Lanes; 8], block: &[Lanes; 16]) {
    compress::lanes(state, block);
}

#[cfg(test)]
mod tests {
    use std::array;

    use super::*;
    use crate::node::LANES;

    /// Runs each branch that this processor supports on a chain of a thousand blocks.
    #[test]
    fn every_version_agrees() {
        let up_to = |detected: bool| [false, detected];
        let word = |i| {
            Lanes(array::from_fn(|lane| {
                ((LANES * i + lane) as u32).wrapping_mul(0x9e37_79b9)
            }))
        };
        let mut state: [Lanes; 8] = array::from_fn(word);
        for round in 0..if cfg!(miri) { 3 } else { 1000 } {
            let block = array::from_fn(|i| if i < 8 { state[i] } else { word(round + i) });
            let mut expected = state;
            for lane in 0..LANES {
                let (before, block) = (state.map(|w| w.0[lane]), block.map(|w| w.0[lane]));
                let mut portable = before;
                compress::single(&mut portable, &block);
                for bmi2 in up_to(is_x86_feature_detected!("bmi2")) {
                    let mut got = before;
                    // SAFETY: the flag is set only if the processor has the feature.
                    unsafe { single_with(bmi2, &mut got, &block) };
                    assert_eq!(got, portable);
                }
                for i in 0..8 {
                    expected[i].0[lane] = portable[i];
                }
            }
            for avx512 in up_to(is_x86_feature_detected!("avx512f")) {
                for avx2 in up_to(is_x86_feature_detected!("avx2")) {
                    let mut got = state;
                    // SAFETY: each flag is set only if the processor has the feature.
                    unsafe { lanes_with(avx512, avx2, &mut got, &block) };
                    assert_eq!(got, expected);
                }
            }
            state = expected;
        }
    }
}
