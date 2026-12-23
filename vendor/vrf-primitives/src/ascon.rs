//! The Ascon permutation (NIST SP 800-232), forwards and backwards.
//!
//! It is generic over the lane, so that one description computes on bits and evaluates the rounds as polynomials over
//! a larger field. Rounds are counted from 0 to 11.

/// The number of rounds.
pub const ROUNDS: usize = 12;

/// The two rotations that the linear layer adds to each lane.
pub const ROTATIONS: [[u32; 2]; 5] = [[19, 28], [61, 39], [1, 6], [10, 17], [7, 41]];

/// The constant that a round adds to lane 2. It panics if there is no such round.
#[inline]
pub fn round_constant(round: usize) -> u64 {
    assert!(round < ROUNDS);
    0xf0 - 0x0f * round as u64
}

/// Sixty-four elements of a commutative ring of characteristic 2.
pub trait Lane: Copy {
    /// The elements 0 and 1 that the bits name, bit j at place j.
    fn from_bits(bits: u64) -> Self;
    /// The sums, place by place.
    fn xor(&self, other: &Self) -> Self;
    /// The products, place by place.
    fn and(&self, other: &Self) -> Self;
    /// Adds 1 to each element.
    fn not(&self) -> Self;
    /// At place j, the sum of the elements at j, j + a and j + b modulo 64, for a and b below 64.
    fn add_rotations(&self, a: u32, b: u32) -> Self;
}

impl Lane for u64 {
    #[inline]
    fn from_bits(bits: u64) -> Self {
        bits
    }

    #[inline]
    fn xor(&self, other: &Self) -> Self {
        *self ^ *other
    }

    #[inline]
    fn and(&self, other: &Self) -> Self {
        *self & *other
    }

    #[inline]
    fn not(&self) -> Self {
        !*self
    }

    #[inline]
    fn add_rotations(&self, a: u32, b: u32) -> Self {
        *self ^ self.rotate_right(a) ^ self.rotate_right(b)
    }
}

/// Five lanes.
#[derive(Clone, Copy)]
pub struct State<L>(pub [L; 5]);

/// a + (b + 1) c.
#[inline]
fn chi<L: Lane>(a: &L, b: &L, c: &L) -> L {
    a.xor(&b.not().and(c))
}

impl<L: Lane> State<L> {
    /// Goes from the state after start rounds to that after end rounds. Each round has degree 2. It panics if end is
    /// above [ROUNDS], and does nothing if start is not below end.
    #[must_use]
    #[inline]
    pub fn forwards(mut self, start: usize, end: usize) -> Self {
        assert!(end <= ROUNDS);
        for round in start..end {
            self.add_constant(round);
            self.sbox();
            self.linear();
        }
        self
    }

    /// The inverse of [Self::forwards] on bits, for the same start and end. Each round has degree 3.
    #[must_use]
    #[inline]
    pub fn backwards(mut self, start: usize, end: usize) -> Self {
        assert!(end <= ROUNDS);
        let mut round = end;
        while round > start {
            round -= 1;
            self.inverse_linear();
            self.inverse_sbox();
            self.add_constant(round);
        }
        self
    }

    /// The sum of two states.
    #[must_use]
    #[inline]
    pub fn xor(&self, other: &Self) -> Self {
        let (x, y) = (&self.0, &other.0);
        Self([x[0].xor(&y[0]), x[1].xor(&y[1]), x[2].xor(&y[2]), x[3].xor(&y[3]), x[4].xor(&y[4])])
    }

    /// Adds the constant of a round. It panics if there is no such round.
    #[inline]
    pub fn add_constant(&mut self, round: usize) {
        self.0[2] = self.0[2].xor(&L::from_bits(round_constant(round)));
    }

    /// The S-box layer. It is Keccak's chi between two affine maps.
    #[inline]
    pub fn sbox(&mut self) {
        let x = &self.0;
        let (a, b, c, d, e) = (x[0].xor(&x[4]), x[1], x[2].xor(&x[1]), x[3], x[4].xor(&x[3]));
        let (a, b, c, d, e) =
            (chi(&a, &b, &c), chi(&b, &c, &d), chi(&c, &d, &e), chi(&d, &e, &a), chi(&e, &a, &b));
        self.0 = [a.xor(&e), b.xor(&a), c.not(), d.xor(&c), e];
    }

    /// The inverse of the S-box layer on bits.
    #[inline]
    pub fn inverse_sbox(&mut self) {
        let x = &self.0;
        let (a, c, e) = (x[0].xor(&x[4]), x[2].not(), x[4]);
        let (b, d) = (x[1].xor(&a), x[3].xor(&c));
        let (a, b, c, d, e) = (
            chi(&a, &b, &chi(&c, &d, &e)),
            chi(&b, &c, &chi(&d, &e, &a)),
            chi(&c, &d, &chi(&e, &a, &b)),
            chi(&d, &e, &chi(&a, &b, &c)),
            chi(&e, &a, &chi(&b, &c, &d)),
        );
        let e = e.xor(&d);
        self.0 = [a.xor(&e), b, c.xor(&b), d, e];
    }

    /// The linear layer raised to the power 2^n, for n up to 5. Squaring doubles the rotations.
    #[inline]
    fn linear_squared(&mut self, n: u32) {
        for i in 0..5 {
            self.0[i] = self.0[i].add_rotations((ROTATIONS[i][0] << n) % 64, (ROTATIONS[i][1] << n) % 64);
        }
    }

    /// The linear layer.
    #[inline]
    pub fn linear(&mut self) {
        self.linear_squared(0);
    }

    /// The inverse of the linear layer, which is its power 63 = 1 + 2 + 4 + 8 + 16 + 32.
    #[inline]
    pub fn inverse_linear(&mut self) {
        for n in 0..6 {
            self.linear_squared(n);
        }
    }
}
