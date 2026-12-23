//! Carry-less products, and the field `F_2[X] / (X^128 + X^7 + X^2 + X + 1)`. Bit i is the coefficient of X^i.

/// The bits at multiples of five.
const COMB: u128 = 0x2108_4210_8421_0842_1084_2108_4210_8421;

/// The bits of x at places that are i modulo five.
#[inline(always)]
fn teeth(x: u64, i: u32) -> u128 {
    (x & ((COMB as u64) << i)) as u128
}

/// The product of two polynomials of degree below 64.
///
/// Each integer product takes every fifth bit of the operands. At most 13 terms meet in one place, so the carries
/// stay within the gaps.
#[inline]
pub fn clmul(a: u64, b: u64) -> u128 {
    let (a0, a1, a2, a3, a4) = (teeth(a, 0), teeth(a, 1), teeth(a, 2), teeth(a, 3), teeth(a, 4));
    let (b0, b1, b2, b3, b4) = (teeth(b, 0), teeth(b, 1), teeth(b, 2), teeth(b, 3), teeth(b, 4));
    let z0 = (a0 * b0) ^ (a1 * b4) ^ (a2 * b3) ^ (a3 * b2) ^ (a4 * b1);
    let z1 = (a0 * b1) ^ (a1 * b0) ^ (a2 * b4) ^ (a3 * b3) ^ (a4 * b2);
    let z2 = (a0 * b2) ^ (a1 * b1) ^ (a2 * b0) ^ (a3 * b4) ^ (a4 * b3);
    let z3 = (a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0) ^ (a4 * b4);
    let z4 = (a0 * b4) ^ (a1 * b3) ^ (a2 * b2) ^ (a3 * b1) ^ (a4 * b0);
    (z0 & COMB) ^ (z1 & (COMB << 1)) ^ (z2 & (COMB << 2)) ^ (z3 & (COMB << 3)) ^ (z4 & (COMB << 4))
}

/// Multiplies by X^64 in the field.
#[inline]
fn times_x64(x: u128) -> u128 {
    let high = x >> 64;
    (x << 64) ^ high ^ (high << 1) ^ (high << 2) ^ (high << 7)
}

/// A sum of products, so that many share one reduction. It is low + middle X^64 + high X^128.
#[derive(Clone, Copy)]
pub struct Unreduced {
    low: u128,
    middle: u128,
    high: u128,
}

impl Unreduced {
    /// The empty sum.
    #[inline]
    pub fn zero() -> Self {
        Self { low: 0, middle: 0, high: 0 }
    }

    /// Adds the product of a and b.
    #[inline]
    pub fn add_product(&mut self, a: u128, b: u128) {
        let (a0, a1) = (a as u64, (a >> 64) as u64);
        let (b0, b1) = (b as u64, (b >> 64) as u64);
        self.low ^= clmul(a0, b0);
        self.middle ^= clmul(a0, b1) ^ clmul(a1, b0);
        self.high ^= clmul(a1, b1);
    }

    /// The sum, in the field.
    #[inline]
    pub fn reduce(&self) -> u128 {
        self.low ^ times_x64(self.middle ^ times_x64(self.high))
    }
}

/// The product in the field.
#[inline]
pub fn mul(a: u128, b: u128) -> u128 {
    let mut product = Unreduced::zero();
    product.add_product(a, b);
    product.reduce()
}
