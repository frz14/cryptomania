//! Eight SHAKE128 streams side by side, whose inputs and outputs are interleaved in words of eight bytes.

use crate::keccak::{RC, RHO, load, store};

/// The number of streams.
pub const STREAMS: usize = 8;
/// The words in one block.
const RATE: usize = 21;

/// Eight states: `0[x + 5 * y][i]` is lane (x, y) of state i.
#[derive(Clone, Copy)]
#[repr(align(64))]
pub struct States(pub [[u64; STREAMS]; 25]);

/// An implementation of Keccak-f\[1600\] on eight states.
pub trait Permute {
    /// Permutes each state.
    fn permute(states: &mut States);
}

/// The implementation by [permute].
pub struct Portable;

impl Permute for Portable {
    fn permute(states: &mut States) {
        permute(states);
    }
}

/// Row Y of state i after theta, rho, pi and chi, where c holds the parities of the columns.
#[inline(always)]
fn row<const Y: usize>(a: &States, c: &[u64; 5], i: usize, out: &mut States) {
    let mut b = [0u64; 5];
    for x in 0..5 {
        let from = (x + 3 * Y) % 5;
        let d = c[(from + 4) % 5] ^ c[(from + 1) % 5].rotate_left(1);
        b[x] = (a.0[from + 5 * x][i] ^ d).rotate_left(RHO[from + 5 * x]);
    }
    for x in 0..5 {
        out.0[x + 5 * Y][i] = b[x] ^ (!b[(x + 1) % 5] & b[(x + 2) % 5]);
    }
}

/// The parities of the columns of state i.
#[inline(always)]
fn parities(a: &States, i: usize) -> [u64; 5] {
    let mut c = [0u64; 5];
    for x in 0..5 {
        c[x] = a.0[x][i] ^ a.0[x + 5][i] ^ a.0[x + 10][i] ^ a.0[x + 15][i] ^ a.0[x + 20][i];
    }
    c
}

/// One round of each state, from a into out. The rows are spelled out because only an innermost loop is vectorised.
#[inline(always)]
fn round(a: &States, rc: u64, out: &mut States) {
    for i in 0..STREAMS {
        let c = parities(a, i);
        row::<0>(a, &c, i, out);
        row::<1>(a, &c, i, out);
        row::<2>(a, &c, i, out);
        row::<3>(a, &c, i, out);
        row::<4>(a, &c, i, out);
        out.0[0][i] ^= rc;
    }
}

/// Permutes each state. It is always inlined, so that the compiler vectorises the loop over the states with whatever
/// instructions the caller has enabled.
#[inline(always)]
pub fn permute(states: &mut States) {
    let mut e = States([[0; STREAMS]; 25]);
    for i in 0..12 {
        round(states, RC[2 * i], &mut e);
        round(&e, RC[2 * i + 1], states);
    }
}

/// Eight sponges that take input.
#[derive(Clone)]
pub struct Xof8 {
    states: States,
    pos: usize,
}

/// Eight sponges that give output.
pub struct Stream8 {
    states: States,
    pos: usize,
}

impl Xof8 {
    /// Eight instances of SHAKE128.
    #[inline]
    pub fn shake128() -> Self {
        Self { states: States([[0; STREAMS]; 25]), pos: 0 }
    }

    #[inline]
    fn xor(&mut self, at: usize, words: &[u64; STREAMS]) {
        for i in 0..STREAMS {
            self.states.0[at][i] ^= words[i];
        }
    }

    /// Appends the eight bytes of word i, low end first, to input i.
    #[inline]
    pub fn absorb<P: Permute>(&mut self, words: &[u64; STREAMS]) {
        self.xor(self.pos, words);
        self.pos += 1;
        if self.pos == RATE {
            P::permute(&mut self.states);
            self.pos = 0;
        }
    }

    /// Appends bytes 8 i to 8 i + 7 to input i.
    #[inline]
    pub fn absorb_stripe<P: Permute>(&mut self, stripe: &[u8; 8 * STREAMS]) {
        let mut words = [0; STREAMS];
        for i in 0..STREAMS {
            words[i] = load(stripe, 8 * i);
        }
        self.absorb::<P>(&words);
    }

    /// Appends the low len bytes of word i to input i, pads the inputs and turns to output. It panics unless len is
    /// below 8.
    #[inline]
    pub fn finish_with(mut self, words: &[u64; STREAMS], len: usize) -> Stream8 {
        assert!(len < 8);
        let mut last = [0; STREAMS];
        for i in 0..STREAMS {
            last[i] = (words[i] & ((1 << (8 * len)) - 1)) ^ (0x1f << (8 * len));
        }
        self.xor(self.pos, &last);
        self.xor(RATE - 1, &[1 << 63; STREAMS]);
        Stream8 { states: self.states, pos: RATE }
    }

    /// Pads the inputs and turns to output.
    #[inline]
    pub fn finish(self) -> Stream8 {
        self.finish_with(&[0; STREAMS], 0)
    }
}

impl Stream8 {
    /// The next eight bytes of each output, as words with the low end first.
    #[inline]
    pub fn squeeze<P: Permute>(&mut self) -> [u64; STREAMS] {
        if self.pos == RATE {
            P::permute(&mut self.states);
            self.pos = 0;
        }
        let words = self.states.0[self.pos];
        self.pos += 1;
        words
    }

    /// The next eight bytes of each output, those of output i from place 8 i.
    #[inline]
    pub fn squeeze_stripe<P: Permute>(&mut self) -> [u8; 8 * STREAMS] {
        let words = self.squeeze::<P>();
        let mut stripe = [0; 8 * STREAMS];
        for i in 0..STREAMS {
            store(&mut stripe, 8 * i, words[i]);
        }
        stripe
    }
}
