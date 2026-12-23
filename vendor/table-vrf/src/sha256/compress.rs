//! The SHA-256 compression function (FIPS 180-4, section 6.2.2) in portable code.

use crate::node::{LANES, Lanes};

#[rustfmt::skip]
const ROUND_CONSTANTS: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compresses one block.
#[inline(always)]
pub fn single(state: &mut [u32; 8], block: &[u32; 16]) {
    let mut variables = *state;
    let mut schedule = *block;

    // Unrolling by hand makes the loop in `lanes` an innermost loop, which LLVM vectorises.
    macro_rules! rounds {
        ($($t:literal)*) => { $(round(&mut variables, &mut schedule, $t);)* };
    }
    rounds! {
         0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
        16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
        32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47
        48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63
    }

    for i in 0..8 {
        state[i] = state[i].wrapping_add(variables[i]);
    }
}

/// Compresses one block in each lane.
#[inline(always)]
pub fn lanes(state: &mut [Lanes; 8], block: &[Lanes; 16]) {
    for lane in 0..LANES {
        let mut lane_state = [0; 8];
        let mut lane_block = [0; 16];
        for i in 0..8 {
            lane_state[i] = state[i].0[lane];
        }
        for i in 0..16 {
            lane_block[i] = block[i].0[lane];
        }
        single(&mut lane_state, &lane_block);
        for i in 0..8 {
            state[i].0[lane] = lane_state[i];
        }
    }
}

/// Runs round `t`. The ring `w` holds the last sixteen words of the message schedule.
#[inline(always)]
fn round(variables: &mut [u32; 8], w: &mut [u32; 16], t: usize) {
    if t >= 16 {
        let (x, y) = (w[(t - 15) % 16], w[(t - 2) % 16]);
        let sigma0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let sigma1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[t % 16] = w[t % 16]
            .wrapping_add(sigma0)
            .wrapping_add(w[(t - 7) % 16])
            .wrapping_add(sigma1);
    }

    let (a, b, c, d) = (variables[0], variables[1], variables[2], variables[3]);
    let (e, f, g, h) = (variables[4], variables[5], variables[6], variables[7]);
    let choice = g ^ (e & (f ^ g));
    let majority = b ^ ((a ^ b) & (b ^ c));
    let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let t1 = h
        .wrapping_add(ROUND_CONSTANTS[t])
        .wrapping_add(w[t % 16])
        .wrapping_add(choice)
        .wrapping_add(sum1);
    let t2 = sum0.wrapping_add(majority);
    *variables = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
}
