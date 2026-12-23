//! AES-128 and AES-256 encryption (FIPS 197), over any implementation of the rounds.
//!
//! A block is a number of 128 bits whose low byte comes first. The portable rounds, those of `u128`, compute the S-box
//! by a circuit.

/// The most blocks that one call encrypts.
pub const PARALLEL_BLOCKS: usize = 8;

const ROUND_CONSTANTS: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// A block, with an implementation of the rounds.
pub trait Block: Copy {
    /// The block with these bits.
    fn from_bits(bits: u128) -> Self;
    /// The bits of the block.
    fn to_bits(self) -> u128;
    /// The sum of two blocks.
    fn xor(self, other: Self) -> Self;
    /// SubBytes, ShiftRows, MixColumns and AddRoundKey on each of at most eight blocks.
    fn round(blocks: &mut [Self], key: Self);
    /// SubBytes, ShiftRows and AddRoundKey on each of at most eight blocks.
    fn last_round(blocks: &mut [Self], key: Self);
}

/// The round keys of a cipher.
#[derive(Clone, Copy)]
pub struct Aes<B, const KEYS: usize>([B; KEYS]);
/// AES-128.
pub type Aes128<B> = Aes<B, 11>;
/// AES-256.
pub type Aes256<B> = Aes<B, 15>;

/// Applies the S-box to four bytes. ShiftRows does nothing to a state with four equal columns.
#[inline]
fn sub_word<B: Block>(word: u32) -> u32 {
    let half = (word as u128) << 32 | word as u128;
    let mut state = [B::from_bits(half << 64 | half)];
    B::last_round(&mut state, B::from_bits(0));
    state[0].to_bits() as u32
}

/// The key schedule, four words at a time, for a key of one block or two.
#[inline]
fn expand<B: Block, const KEY_BLOCKS: usize, const KEYS: usize>(key: &[B; KEY_BLOCKS]) -> Aes<B, KEYS> {
    let mut keys = [B::from_bits(0); KEYS];
    for i in 0..KEY_BLOCKS {
        keys[i] = key[i];
    }
    for i in KEY_BLOCKS..KEYS {
        let mut word = sub_word::<B>((keys[i - 1].to_bits() >> 96) as u32);
        if i % KEY_BLOCKS == 0 {
            word = word.rotate_right(8) ^ ROUND_CONSTANTS[i / KEY_BLOCKS - 1];
        }
        let mut sums = keys[i - KEY_BLOCKS].to_bits() ^ word as u128;
        sums ^= sums << 32;
        sums ^= sums << 64;
        keys[i] = B::from_bits(sums);
    }
    Aes(keys)
}

/// AES-128 under a key.
#[inline]
pub fn aes128<B: Block>(key: B) -> Aes128<B> {
    expand(&[key])
}

/// AES-256 under the key whose first 16 bytes are low and whose last 16 are high.
#[inline]
pub fn aes256<B: Block>(low: B, high: B) -> Aes256<B> {
    expand(&[low, high])
}

impl<B: Block, const KEYS: usize> Aes<B, KEYS> {
    /// Encrypts at most eight blocks, and panics on more.
    #[inline]
    pub fn encrypt_parallel<const N: usize>(&self, mut blocks: [B; N]) -> [B; N] {
        assert!(N <= PARALLEL_BLOCKS);
        for i in 0..N {
            blocks[i] = blocks[i].xor(self.0[0]);
        }
        for round in 1..KEYS - 1 {
            B::round(&mut blocks, self.0[round]);
        }
        B::last_round(&mut blocks, self.0[KEYS - 1]);
        blocks
    }

    /// Encrypts one block.
    #[inline]
    pub fn encrypt(&self, block: B) -> B {
        self.encrypt_parallel([block])[0]
    }

    /// Block i is the encryption of nonce XOR i.
    #[inline]
    pub fn encrypt_counters(&self, nonce: B) -> [B; PARALLEL_BLOCKS] {
        let mut blocks = [nonce; PARALLEL_BLOCKS];
        for i in 0..PARALLEL_BLOCKS {
            blocks[i] = nonce.xor(B::from_bits(i as u128));
        }
        self.encrypt_parallel(blocks)
    }

    /// Sets out\[i\] to the encryption of nonce XOR i. Under one key, two nonces can give common blocks unless they
    /// differ in a bit above those that the indices use.
    #[inline]
    pub fn fill(&self, nonce: u128, out: &mut [B]) {
        let mut blocks = [B::from_bits(0); PARALLEL_BLOCKS];
        for i in 0..out.len() {
            if i % PARALLEL_BLOCKS == 0 {
                blocks = self.encrypt_counters(B::from_bits(nonce ^ i as u128));
            }
            out[i] = blocks[i % PARALLEL_BLOCKS];
        }
    }
}

impl Block for u128 {
    #[inline]
    fn from_bits(bits: u128) -> Self {
        bits
    }

    #[inline]
    fn to_bits(self) -> u128 {
        self
    }

    #[inline]
    fn xor(self, other: Self) -> Self {
        self ^ other
    }

    #[inline]
    fn round(blocks: &mut [Self], key: Self) {
        sub_blocks(blocks);
        for i in 0..blocks.len() {
            blocks[i] = mix_columns(shift_rows(blocks[i])) ^ key;
        }
    }

    #[inline]
    fn last_round(blocks: &mut [Self], key: Self) {
        sub_blocks(blocks);
        for i in 0..blocks.len() {
            blocks[i] = shift_rows(blocks[i]) ^ key;
        }
    }
}

/// SubBytes on at most eight blocks. It panics on more.
#[inline]
fn sub_blocks(blocks: &mut [u128]) {
    assert!(blocks.len() <= PARALLEL_BLOCKS);
    let mut all = [0; PARALLEL_BLOCKS];
    for i in 0..blocks.len() {
        all[i] = blocks[i];
    }
    sub_bytes(&mut all);
    for i in 0..blocks.len() {
        blocks[i] = all[i];
    }
}

/// SubBytes on eight blocks.
fn sub_bytes(words: &mut [u128; 8]) {
    transpose(words);
    sbox(words);
    transpose(words);
}

/// Exchanges the bits of word i that mask << width selects with those of word i + width that mask selects.
#[inline(always)]
fn swap(words: &mut [u128; 8], i: usize, width: usize, mask: u128) {
    let difference = ((words[i] >> width) ^ words[i + width]) & mask;
    words[i] ^= difference << width;
    words[i + width] ^= difference;
}

/// Transposes the 8 by 8 matrix of bits at each byte position: bit i of a byte of word j goes to bit j in word i.
#[inline(always)]
fn transpose(words: &mut [u128; 8]) {
    const ONES: u128 = 0x5555_5555_5555_5555_5555_5555_5555_5555;
    const TWOS: u128 = 0x3333_3333_3333_3333_3333_3333_3333_3333;
    const FOURS: u128 = 0x0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f_0f0f;
    swap(words, 0, 1, ONES);
    swap(words, 2, 1, ONES);
    swap(words, 4, 1, ONES);
    swap(words, 6, 1, ONES);
    swap(words, 0, 2, TWOS);
    swap(words, 1, 2, TWOS);
    swap(words, 4, 2, TWOS);
    swap(words, 5, 2, TWOS);
    swap(words, 0, 4, FOURS);
    swap(words, 1, 4, FOURS);
    swap(words, 2, 4, FOURS);
    swap(words, 3, 4, FOURS);
}

/// The S-box on 128 bytes, where word i holds bit i of each. A byte a has halves A and B in GF(16), and is inverted
/// through its norm d = a^17. The program sbox.py derives the circuit and prints this function.
#[inline(always)]
fn sbox(words: &mut [u128; 8]) {
    let (b0, b1, b2, b3) = (words[0], words[1], words[2], words[3]);
    let (b4, b5, b6, b7) = (words[4], words[5], words[6], words[7]);
    // Sums of bits of the halves A and B, and the linear part of the norm d.
    let u0 = b4 ^ b5;
    let u1 = b5 ^ b6;
    let u2 = b1 ^ b3;
    let u3 = u1 ^ u2;
    let u4 = u0 ^ u3;
    let u5 = b7 ^ u4;
    let u6 = b6 ^ u5;
    let u7 = b0 ^ u6;
    let u8 = u1 ^ u7;
    let u9 = b2 ^ u5;
    let u10 = u2 ^ u9;
    let u11 = u8 ^ u10;
    let u12 = b3 ^ u11;
    let u13 = u3 ^ u12;
    let u14 = u6 ^ u11;
    let u15 = b7 ^ u13;
    let u16 = u1 ^ u14;
    let u17 = u5 ^ u12;
    let u18 = b1 ^ u4;
    let u19 = u0 ^ u14;
    let u20 = b0 ^ u15;
    // The nine products for A * B.
    let m0 = u5 & u7;
    let m1 = u12 & u6;
    let m2 = u17 & b0;
    let m3 = u0 & u10;
    let m4 = u4 & u8;
    let m5 = u3 & u11;
    let m6 = u13 & u14;
    let m7 = u15 & u16;
    let m8 = b7 & u1;
    // Sums of bits of the halves C and D of d.
    let d0 = m6 ^ u18;
    let d1 = m8 ^ u20;
    let d2 = m0 ^ d0;
    let d3 = m1 ^ m7;
    let d4 = d2 ^ d3;
    let d5 = m2 ^ u2;
    let d6 = d1 ^ d5;
    let d7 = d3 ^ d6;
    let d8 = d4 ^ d7;
    let d9 = m3 ^ d1;
    let d10 = m4 ^ d0;
    let d11 = d9 ^ d10;
    let d12 = m5 ^ m7;
    let d13 = u19 ^ d12;
    let d14 = d10 ^ d13;
    let d15 = d11 ^ d14;
    // The three products for C * D.
    let n0 = d4 & d15;
    let n1 = d8 & d14;
    let n2 = d7 & d11;
    // Sums of bits of 1/e, where e is the norm of d.
    let e0 = d4 ^ d14;
    let e1 = n0 ^ n2;
    let e2 = e0 ^ e1;
    let e3 = d8 ^ d11;
    let e4 = n0 ^ n1;
    let e5 = e3 ^ e4;
    let e6 = e2 ^ e5;
    // The products for C/e and D/e.
    let p0 = d4 & e6;
    let p1 = d8 & e2;
    let p2 = d7 & e5;
    let p3 = d15 & e6;
    let p4 = d14 & e2;
    let p5 = d11 & e5;
    // Sums of bits of 1/d.
    let v0 = p0 ^ p1;
    let v1 = p0 ^ p2;
    let v2 = v0 ^ v1;
    let v3 = p3 ^ p4;
    let v4 = v2 ^ v3;
    let v5 = p3 ^ p5;
    let v6 = v0 ^ v5;
    let v7 = v3 ^ v5;
    let v8 = v4 ^ v6;
    // The products for A/d and B/d.
    let q0 = u5 & v7;
    let q1 = u12 & v3;
    let q2 = u17 & v5;
    let q3 = u0 & v0;
    let q4 = u4 & v1;
    let q5 = u3 & v2;
    let q6 = u13 & v4;
    let q7 = u15 & v6;
    let q8 = b7 & v8;
    let q9 = u7 & v7;
    let q10 = u6 & v3;
    let q11 = b0 & v5;
    let q12 = u10 & v0;
    let q13 = u8 & v1;
    let q14 = u11 & v2;
    let q15 = u14 & v4;
    let q16 = u16 & v6;
    let q17 = u1 & v8;
    // The inverse in the byte's own basis, and the affine map.
    let w0 = q8 ^ q7;
    let w1 = q3 ^ w0;
    let w2 = q4 ^ w1;
    let w3 = q6 ^ q7;
    let w4 = w2 ^ w3;
    let w5 = q14 ^ q15;
    let w6 = q16 ^ w5;
    let w7 = q13 ^ w4;
    let w8 = w6 ^ w7;
    let w9 = q5 ^ w1;
    let w10 = w8 ^ w9;
    let w11 = q2 ^ w0;
    let w12 = q0 ^ w2;
    let w13 = w10 ^ w11;
    let r4 = w12 ^ w13;
    let w14 = q11 ^ r4;
    let w15 = q12 ^ w6;
    let w16 = q10 ^ q16;
    let w17 = w14 ^ w16;
    let r2 = q1 ^ w11;
    let r3 = q17 ^ w17;
    let w18 = q9 ^ w14;
    let w19 = w15 ^ w18;
    let w20 = q15 ^ w15;
    let r7 = w17 ^ w20;
    let r0 = !w8;
    let r1 = !w4;
    let r5 = !w10;
    let r6 = !w19;
    *words = [r0, r1, r2, r3, r4, r5, r6, r7];
}

const FIRST_ROW: u128 = 0x0000_00ff_0000_00ff_0000_00ff_0000_00ff;

#[inline]
fn shift_rows(state: u128) -> u128 {
    (state & FIRST_ROW)
        | (state.rotate_right(32) & (FIRST_ROW << 8))
        | (state.rotate_right(64) & (FIRST_ROW << 16))
        | (state.rotate_right(96) & (FIRST_ROW << 24))
}

/// Puts row r + 1 in the place of row r, in each column.
#[inline]
fn next_row(x: u128) -> u128 {
    ((x & !FIRST_ROW) >> 8) | ((x & FIRST_ROW) << 24)
}

/// Multiplies each byte by X in the field of the S-box.
#[inline]
fn double_bytes(x: u128) -> u128 {
    let carry = (x >> 7) & 0x0101_0101_0101_0101_0101_0101_0101_0101;
    ((x & 0x7f7f_7f7f_7f7f_7f7f_7f7f_7f7f_7f7f_7f7f) << 1)
        ^ carry
        ^ (carry << 1)
        ^ (carry << 3)
        ^ (carry << 4)
}

#[inline]
fn mix_columns(state: u128) -> u128 {
    let pairs = state ^ next_row(state);
    double_bytes(pairs) ^ next_row(state) ^ next_row(next_row(pairs))
}
