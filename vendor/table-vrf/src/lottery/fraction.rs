//! Branch-free arithmetic on 256-bit fractions.

use std::hint::black_box;

use crate::node::Node;

/// A multiple of 2^−256 in [0, 1), with the least significant limb first.
#[derive(Clone, Copy)]
pub struct Fraction([u64; 4]);

impl Fraction {
    pub const ZERO: Self = Self([0; 4]);

    /// Rounds down a public ratio that is below one.
    pub fn from_ratio(numerator: u32, denominator: u32) -> Self {
        debug_assert!(numerator < denominator);
        let (mut remainder, denominator) = (u128::from(numerator), u128::from(denominator));
        let mut limbs = [0; 4];
        for i in 0..4 {
            remainder <<= 64;
            limbs[3 - i] = (remainder / denominator) as u64;
            remainder %= denominator;
        }
        Self(limbs)
    }

    /// Reads a hash as a big-endian integer over 2^256.
    pub fn from_node(node: Node) -> Self {
        let mut limbs = [0; 4];
        for i in 0..4 {
            limbs[i] = (u64::from(node.0[6 - 2 * i]) << 32) | u64::from(node.0[7 - 2 * i]);
        }
        Self(limbs)
    }

    /// The leading 64 bits.
    pub fn top(self) -> u64 {
        self.0[3]
    }

    /// The integer part of `self · factor`.
    pub fn floor_times(self, factor: u64) -> u64 {
        let mut carry = 0;
        for i in 0..4 {
            carry = multiply_add(self.0[i], factor, 0, carry).1;
        }
        carry
    }

    pub fn is_below(self, other: Self) -> Mask {
        let mut borrow = false;
        for i in 0..4 {
            let (difference, first) = self.0[i].overflowing_sub(other.0[i]);
            let (_, second) = difference.overflowing_sub(borrow as u64);
            borrow = first | second;
        }
        Mask::new(borrow)
    }

    /// Rounds the product down.
    pub fn times(self, other: Self) -> Self {
        let mut wide = [0; 8];
        for i in 0..4 {
            let mut carry = 0;
            for j in 0..4 {
                let (low, high) = multiply_add(self.0[i], other.0[j], wide[i + j], carry);
                wide[i + j] = low;
                carry = high;
            }
            wide[i + 4] = carry;
        }
        Self([wide[4], wide[5], wide[6], wide[7]])
    }
}

/// The low and high limbs of a · b + c + d, which cannot overflow.
fn multiply_add(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let wide = u128::from(a) * u128::from(b) + u128::from(c) + u128::from(d);
    (wide as u64, (wide >> 64) as u64)
}

/// A secret condition, as all ones or all zeros.
#[derive(Clone, Copy)]
pub struct Mask(u64);

impl Mask {
    /// The `black_box` discourages the compiler from turning a selection back into a branch. It is
    /// only a hint, so the generated code must be checked.
    pub fn new(condition: bool) -> Self {
        Self(black_box((condition as u64).wrapping_neg()))
    }

    pub fn select(self, if_set: Fraction, if_clear: Fraction) -> Fraction {
        let mut limbs = [0; 4];
        for i in 0..4 {
            limbs[i] = (self.0 & if_set.0[i]) | (!self.0 & if_clear.0[i]);
        }
        Fraction(limbs)
    }

    pub fn bit(self) -> u32 {
        (self.0 & 1) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_fraction_is_below_one() {
        assert_eq!(Fraction([u64::MAX; 4]).floor_times(1), 0);
        assert_eq!(Fraction([u64::MAX; 4]).floor_times(u64::MAX), u64::MAX - 1);
    }

    #[test]
    fn a_product_just_below_one_unit_is_zero() {
        assert_eq!(
            Fraction([u64::MAX; 4]).times(Fraction([1, 0, 0, 0])).0,
            [0; 4]
        );
    }
}
