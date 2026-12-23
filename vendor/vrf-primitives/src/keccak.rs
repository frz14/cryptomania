//! Keccak-f\[1600\], SHAKE128 and SHAKE256 (FIPS 202). Time depends on lengths alone.

/// The round constants of iota.
pub(crate) const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
/// The offsets of rho, by lane.
pub(crate) const RHO: [u32; 25] =
    [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

/// Row y of the state after theta, rho, pi and chi, where d holds the sums of theta.
#[inline(always)]
fn keccak_row(a: &[u64; 25], d: &[u64; 5], y: usize, out: &mut [u64; 25]) {
    let mut b = [0u64; 5];
    for x in 0..5 {
        let from = (x + 3 * y) % 5;
        b[x] = (a[from + 5 * x] ^ d[from]).rotate_left(RHO[from + 5 * x]);
    }
    for x in 0..5 {
        out[x + 5 * y] = b[x] ^ (!b[(x + 1) % 5] & b[(x + 2) % 5]);
    }
}

/// One round (FIPS 202, Algorithms 1 to 6), from a into out. Lane x + 5 y holds the bits A[x, y, z].
#[inline(always)]
fn keccak_round(a: &[u64; 25], rc: u64, out: &mut [u64; 25]) {
    let mut c = [0u64; 5];
    for x in 0..5 {
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    let mut d = [0u64; 5];
    for x in 0..5 {
        d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
    }
    keccak_row(a, &d, 0, out);
    keccak_row(a, &d, 1, out);
    keccak_row(a, &d, 2, out);
    keccak_row(a, &d, 3, out);
    keccak_row(a, &d, 4, out);
    out[0] ^= rc;
}

/// Keccak-f\[1600\]. Rounds go in pairs, through a second state.
#[inline(never)]
pub fn keccak_f(a: &mut [u64; 25]) {
    let mut e = [0u64; 25];
    for i in 0..12 {
        keccak_round(a, RC[2 * i], &mut e);
        keccak_round(&e, RC[2 * i + 1], a);
    }
}

/// The eight bytes from place at, low end first.
#[inline(always)]
pub(crate) fn load(data: &[u8], at: usize) -> u64 {
    let b = &data[at..at + 8];
    (b[0] as u64)
        | (b[1] as u64) << 8
        | (b[2] as u64) << 16
        | (b[3] as u64) << 24
        | (b[4] as u64) << 32
        | (b[5] as u64) << 40
        | (b[6] as u64) << 48
        | (b[7] as u64) << 56
}

/// Writes a lane as eight bytes from place at, low end first.
#[inline(always)]
pub(crate) fn store(out: &mut [u8], at: usize, lane: u64) {
    let b = &mut out[at..at + 8];
    b[0] = lane as u8;
    b[1] = (lane >> 8) as u8;
    b[2] = (lane >> 16) as u8;
    b[3] = (lane >> 24) as u8;
    b[4] = (lane >> 32) as u8;
    b[5] = (lane >> 40) as u8;
    b[6] = (lane >> 48) as u8;
    b[7] = (lane >> 56) as u8;
}

/// A sponge that takes input. finish turns it into a [Stream] of output.
#[derive(Clone)]
pub struct Xof {
    state: [u64; 25],
    rate: usize,
    pos: usize,
}

/// A sponge that gives output.
pub struct Stream {
    state: [u64; 25],
    rate: usize,
    pos: usize,
}

impl Xof {
    /// SHAKE128.
    #[inline]
    pub fn shake128() -> Self {
        Self { state: [0; 25], rate: 168, pos: 0 }
    }

    /// SHAKE256.
    #[inline]
    pub fn shake256() -> Self {
        Self { state: [0; 25], rate: 136, pos: 0 }
    }

    #[inline]
    fn xor(&mut self, at: usize, byte: u8) {
        self.state[at / 8] ^= (byte as u64) << (8 * (at % 8));
    }

    /// Appends data to the input, eight bytes at a time where the place allows.
    #[inline]
    pub fn absorb(&mut self, data: &[u8]) {
        let mut at = 0;
        while at < data.len() {
            if self.pos % 8 == 0 && data.len() - at >= 8 {
                self.state[self.pos / 8] ^= load(data, at);
                at += 8;
                self.pos += 8;
            } else {
                self.xor(self.pos, data[at]);
                at += 1;
                self.pos += 1;
            }
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
        }
    }

    /// Appends data and hands the sponge back.
    #[must_use]
    #[inline]
    pub fn with(mut self, data: &[u8]) -> Self {
        self.absorb(data);
        self
    }

    /// Pads the input and turns to output.
    pub fn finish(mut self) -> Stream {
        self.xor(self.pos, 0x1f);
        self.xor(self.rate - 1, 0x80);
        keccak_f(&mut self.state);
        Stream { state: self.state, rate: self.rate, pos: 0 }
    }
}

impl Stream {
    /// The next byte.
    #[inline]
    pub fn byte(&mut self) -> u8 {
        if self.pos == self.rate {
            keccak_f(&mut self.state);
            self.pos = 0;
        }
        let byte = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
        self.pos += 1;
        byte
    }

    /// Fills out with the next bytes, eight at a time where the place allows.
    #[inline]
    pub fn squeeze(&mut self, out: &mut [u8]) {
        let mut at = 0;
        while at < out.len() {
            if self.pos == self.rate {
                keccak_f(&mut self.state);
                self.pos = 0;
            }
            if self.pos % 8 == 0 && out.len() - at >= 8 {
                store(out, at, self.state[self.pos / 8]);
                at += 8;
                self.pos += 8;
            } else {
                out[at] = (self.state[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
                at += 1;
                self.pos += 1;
            }
        }
    }

    /// The next N bytes.
    #[inline]
    pub fn read<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        self.squeeze(&mut out);
        out
    }
}
