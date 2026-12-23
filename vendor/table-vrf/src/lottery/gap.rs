//! Turns a uniform fraction u into the geometric gap ⌊ln u / ln(1 − p)⌋, without floating point.
//!
//! Apart from rounding, the gap is the largest g with u < (1 − p)^g. It is found bit by bit from
//! the top, with 256-bit products rounded down. Owners and verifiers must agree on every bit, so
//! this procedure is the definition. A result of an epoch or more means only that the gap leaves
//! the epoch.

use super::Terms;
use super::fraction::{Fraction, Mask};

/// A bound on how far the 64-bit search falls short of the exact one, in units of 2^−64. It starts
/// one unit short, and each of its at most 21 products loses fewer than two more.
const SHORTFALL: u64 = 64;

/// Finds the gaps for one cap and one length of epoch.
pub struct Gaps {
    /// (1 − p)^(2^k), from k = 0 until 2^k is the length of an epoch.
    powers: Vec<Fraction>,
}

impl Gaps {
    pub fn new(terms: &Terms) -> Self {
        let mut power = terms.cap().complement();
        let mut powers = Vec::new();
        powers.push(power);
        for _ in 0..terms.shape().epoch_slots.ilog2() {
            power = power.times(power);
            powers.push(power);
        }
        Self { powers }
    }

    /// The definition, with no branch on u. It stays out of line so that its code can be checked.
    #[inline(never)]
    pub fn gap(&self, u: Fraction) -> u32 {
        let mut gap = 0;
        // This is (1 − p) to the power of the bits found so far. While they are all zero its true
        // value is one, which a `Fraction` cannot hold.
        let mut bound = Fraction::ZERO;
        for i in 0..self.powers.len() {
            let power = self.powers[self.powers.len() - 1 - i];
            let trial = Mask::new(gap == 0).select(power, bound.times(power));
            let below = u.is_below(trial);
            bound = below.select(trial, bound);
            gap = (gap << 1) | below.bit();
        }
        gap
    }

    /// The same function for a public u. It uses 64 bits, unless a comparison is too close to call.
    pub fn gap_vartime(&self, u: Fraction) -> u32 {
        let mut gap = 0;
        let mut bound = u64::MAX;
        for i in 0..self.powers.len() {
            let power = self.powers[self.powers.len() - 1 - i];
            let trial = ((u128::from(bound) * u128::from(power.top())) >> 64) as u64;
            if u.top().wrapping_sub(trial) < SHORTFALL {
                return self.gap(u);
            }
            let below = u.top() < trial;
            // A mask, since a branch on this bit could not be predicted.
            let mask = (below as u64).wrapping_neg();
            bound = (trial & mask) | (bound & !mask);
            gap = (gap << 1) | below as u32;
        }
        gap
    }
}

#[cfg(test)]
mod tests {
    use std::{array, iter};

    use super::*;
    use crate::hash;
    use crate::node::Node;
    use crate::sha256::split_u64;

    /// The C's draws on both sides of a boundary between gaps, with their gaps.
    fn boundaries() -> impl Iterator<Item = (Node, u32)> {
        include_str!("../../tests/data/gaps.txt")
            .lines()
            .map(|line| {
                let (gap, hex) = line.strip_prefix("gap ").unwrap().split_once(" x").unwrap();
                let word = |i| u32::from_str_radix(&hex[8 * i..][..8], 16).unwrap();
                (Node(array::from_fn(word)), gap.parse().unwrap())
            })
    }

    #[test]
    fn boundaries_match_the_c() {
        let gaps = Gaps::new(&Terms::ONE_BEACON);
        assert!(boundaries().count() > 200);
        for (u, expected) in boundaries() {
            assert_eq!(gaps.gap(Fraction::from_node(u)), expected);
            assert_eq!(gaps.gap_vartime(Fraction::from_node(u)), expected);
        }
    }

    #[test]
    fn the_shortcut_is_exact_near_boundaries() {
        let gaps = Gaps::new(&Terms::ONE_BEACON);
        for (mut u, _) in boundaries() {
            let top = Fraction::from_node(u).top();
            for offset in -150..150 {
                [u.0[0], u.0[1]] = split_u64(top.wrapping_add_signed(offset));
                assert_eq!(
                    gaps.gap_vartime(Fraction::from_node(u)),
                    gaps.gap(Fraction::from_node(u))
                );
            }
        }
    }

    #[test]
    fn random_gaps_match_the_logarithm() {
        let gaps = Gaps::new(&Terms::ONE_BEACON);
        for u in iter::successors(Some(Node([0; 8])), |x| Some(hash::step(x)))
            .skip(1)
            .take(100_000)
            .map(Fraction::from_node)
        {
            let expected = (u.top() as f64 / 2f64.powi(64)).ln() / (-0.001f64).ln_1p();
            assert_eq!(gaps.gap(u), expected as u32);
            assert_eq!(gaps.gap_vartime(u), expected as u32);
        }
    }
}
