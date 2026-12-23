//! 256-bit values, held as the big-endian words that SHA-256 reads and writes.

use std::fmt;

/// The number of messages that are hashed in lockstep.
pub const LANES: usize = 16;

/// One word from each of [`LANES`] messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(align(64))]
pub struct Lanes(pub [u32; LANES]);

impl Lanes {
    /// Puts `first + lane · stride` in each lane.
    pub fn counting(first: u32, stride: u32) -> Self {
        let mut words = [0; LANES];
        for lane in 0..LANES {
            words[lane] = first + lane as u32 * stride;
        }
        Self(words)
    }
}

/// A 256-bit value, or with `W = Lanes` sixteen of them. Equality is variable-time.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Node<W = u32>(pub [W; 8]);

/// A 128-bit value: a Merkle table's salt, or one of its secrets.
pub type Half<W = u32> = [W; 4];

impl Node {
    pub const BYTES: usize = 32;

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(read_words(bytes, 0))
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        write_words(&mut bytes, 0, &self.0);
        bytes
    }
}

impl Node<Lanes> {
    /// Zero in every lane.
    pub const ZERO: Self = Self([Lanes([0; LANES]); 8]);

    pub fn lane(&self, lane: usize) -> Node {
        let mut words = [0; 8];
        for i in 0..8 {
            words[i] = self.0[i].0[lane];
        }
        Node(words)
    }

    pub fn set_lane(&mut self, lane: usize, node: &Node) {
        for i in 0..8 {
            self.0[i].0[lane] = node.0[i];
        }
    }

    /// Appends the first `count` lanes to `nodes`.
    pub fn append_lanes(&self, count: usize, nodes: &mut Vec<Node>) {
        for lane in 0..count {
            nodes.push(self.lane(lane));
        }
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|word| write!(f, "{word:08x}"))
    }
}

/// Decodes the big-endian word that starts at `at`.
#[inline(always)]
pub fn read_word(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Decodes big-endian words, from `at` on. The caller has already checked the length.
#[inline(always)]
pub fn read_words<const N: usize>(bytes: &[u8], at: usize) -> [u32; N] {
    let mut words = [0; N];
    for i in 0..N {
        words[i] = read_word(bytes, at + 4 * i);
    }
    words
}

/// Encodes big-endian words, from `at` on.
#[inline(always)]
pub fn write_words(bytes: &mut [u8], at: usize, words: &[u32]) {
    for i in 0..words.len() {
        let word = words[i].to_be_bytes();
        bytes[at + 4 * i] = word[0];
        bytes[at + 4 * i + 1] = word[1];
        bytes[at + 4 * i + 2] = word[2];
        bytes[at + 4 * i + 3] = word[3];
    }
}
