//! SHA-256 over big-endian words, on one message or on sixteen in lockstep.
//!
//! Code that is generic over [`Word`] serves both cases, so each use of the hash is written once.

mod compress;
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
mod x86;

#[cfg(not(all(target_arch = "x86_64", not(feature = "portable"))))]
use compress as backend;
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
use x86 as backend;

use vrf_primitives::secret;

use crate::node::{LANES, Lanes, read_word};

const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A word of one message (`u32`) or of sixteen ([`Lanes`]).
pub trait Word: Copy {
    /// Puts the same word in every lane.
    fn splat(word: u32) -> Self;

    fn compress(state: &mut [Self; 8], block: &[Self; 16]);
}

impl Word for u32 {
    #[inline(always)]
    fn splat(word: u32) -> Self {
        word
    }

    fn compress(state: &mut [Self; 8], block: &[Self; 16]) {
        backend::single(state, block);
    }
}

impl Word for Lanes {
    #[inline(always)]
    fn splat(word: u32) -> Self {
        Self([word; LANES])
    }

    fn compress(state: &mut [Self; 8], block: &[Self; 16]) {
        backend::lanes(state, block);
    }
}

/// A hash in progress. Copying it shares the work on a common prefix.
#[derive(Clone, Copy)]
pub struct Sha256<W = u32> {
    state: [W; 8],
    block: [W; 16],
    words_absorbed: u64,
}

impl<W: Word> Sha256<W> {
    #[inline(always)]
    pub fn new() -> Self {
        let zero = W::splat(0);
        let mut state = [zero; 8];
        for i in 0..8 {
            state[i] = W::splat(INITIAL_STATE[i]);
        }
        Self {
            state,
            block: [zero; 16],
            words_absorbed: 0,
        }
    }

    /// Appends one word to the message.
    #[inline(always)]
    pub fn push(&mut self, word: W) {
        let filled = (self.words_absorbed % 16) as usize;
        self.block[filled] = word;
        self.words_absorbed += 1;
        if filled == 15 {
            W::compress(&mut self.state, &self.block);
        }
    }

    /// Appends words to the message.
    #[inline(always)]
    pub fn absorb(&mut self, words: &[W]) {
        for i in 0..words.len() {
            self.push(words[i]);
        }
    }

    /// Appends the same words to every lane.
    #[inline(always)]
    pub fn absorb_shared(&mut self, words: &[u32]) {
        for i in 0..words.len() {
            self.push(W::splat(words[i]));
        }
    }

    /// Returns the digest.
    #[inline(always)]
    pub fn finish(mut self) -> [W; 8] {
        let bits = self.words_absorbed.wrapping_mul(32);
        self.push(W::splat(0x8000_0000));
        self.close(bits)
    }

    /// Appends any number of bytes, and returns the digest.
    #[inline(always)]
    pub fn finish_with(mut self, bytes: &[u8]) -> [W; 8] {
        let bits = self
            .words_absorbed
            .wrapping_mul(32)
            .wrapping_add((bytes.len() as u64).wrapping_mul(8));

        let (words, tail) = (bytes.len() / 4, bytes.len() % 4);
        for i in 0..words {
            self.push(W::splat(read_word(bytes, 4 * i)));
        }
        let mut last = [0; 4];
        for i in 0..tail {
            last[i] = bytes[4 * words + i];
        }
        last[tail] = 0x80;
        self.push(W::splat(u32::from_be_bytes(last)));
        self.close(bits)
    }

    /// Appends the zeros of the padding and the length in bits, and returns the digest.
    #[inline(always)]
    fn close(mut self, bits: u64) -> [W; 8] {
        let zeros = (30 - self.words_absorbed % 16) % 16;
        for _ in 0..zeros {
            self.push(W::splat(0));
        }
        self.absorb_shared(&split_u64(bits));
        self.state
    }
}

impl Sha256 {
    /// Overwrites what the hash holds of its message.
    pub fn erase(&mut self) {
        secret::erase(&mut self.state);
        secret::erase(&mut self.block);
    }

    #[cfg(test)]
    pub fn is_erased(&self) -> bool {
        self.state == [0; 8] && self.block == [0; 16]
    }
}

/// Splits an integer into its high and low words.
pub fn split_u64(value: u64) -> [u32; 2] {
    [(value >> 32) as u32, value as u32]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Node;

    fn sha256(message: &[u8]) -> Node {
        Node(Sha256::new().finish_with(message))
    }

    #[track_caller]
    fn assert_digest(message: &[u8], expected: &str) {
        assert_eq!(format!("{:?}", sha256(message)), expected);
    }

    #[test]
    fn nist_known_answers() {
        assert_digest(
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
        assert_digest(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        );
        assert_digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        );
        assert_digest(
            &vec![b'a'; 1_000_000],
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        );
    }

    /// The expected digest of digests comes from Python's `hashlib`.
    #[test]
    fn every_length_of_padding() {
        let message: Vec<u8> = (0..200).collect();
        let digests: Vec<u8> = (0..=200)
            .flat_map(|n| sha256(&message[..n]).to_bytes())
            .collect();
        assert_digest(
            &digests,
            "64ef7c229fce2408b5336b6a542fea0e078c3a87d2da85cb3fc52e2008b65021",
        );
    }

    #[test]
    fn each_lane_hashes_its_own_message() {
        for length in 0..50 {
            let words: Vec<_> = (0..length)
                .map(|i| Lanes::counting(LANES as u32 * i, 1))
                .collect();
            let mut hasher = Sha256::<Lanes>::new();
            hasher.absorb(&words);
            let digests = Node(hasher.finish());
            for lane in 0..LANES {
                let message: Vec<u8> = words.iter().flat_map(|w| w.0[lane].to_be_bytes()).collect();
                assert_eq!(digests.lane(lane), sha256(&message));
            }
        }
    }
}
