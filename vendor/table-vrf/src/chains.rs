//! Hash chains under a Merkle tree: the key of both the chain tree and the lottery.

use vrf_primitives::secret;

use crate::merkle::{Path, Tree};
use crate::node::{LANES, Lanes, Node, read_words, write_words};
use crate::{Error, Seed, error, hash};

/// The design's position (c, j). Steps run from 1 to the chain's length, and step 0 is the head.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub chain: u32,
    pub step: u32,
}

/// Hashes x(c, j) to x(c, j − `steps`).
pub fn walk(secret: Node, steps: u32) -> Node {
    let mut x = secret;
    for _ in 0..steps {
        x = hash::step(&x);
    }
    x
}

fn walk_lanes(secrets: Node<Lanes>, steps: u32) -> Node<Lanes> {
    let mut x = secrets;
    for _ in 0..steps {
        x = hash::step_lanes(&x);
    }
    x
}

/// The owner's side: a seed, the tree over the heads, and the chain that was last in use.
pub struct Chains {
    seed: Seed,
    length: u32,
    tree: Tree,
    cached: CachedChain,
}

/// A whole chain, which is erased when it is dropped or replaced.
struct CachedChain {
    chain: u32,
    /// Runs from x(c, L) to x(c, 1), or is empty while no chain is cached.
    secrets: Vec<Node>,
}

impl CachedChain {
    fn derive(seed: &Seed, chain: u32, length: u32) -> Self {
        let mut x = hash::chain_end(&seed.0, chain);
        let mut secrets = Vec::with_capacity(length as usize);
        secrets.push(x);
        for _ in 1..length {
            x = hash::step(&x);
            secrets.push(x);
        }
        Self { chain, secrets }
    }

    fn erase(&mut self) {
        for node in &mut self.secrets {
            secret::erase(&mut node.0);
        }
    }
}

impl Drop for CachedChain {
    fn drop(&mut self) {
        self.erase();
    }
}

/// The heads of the first `count` chains.
fn heads(seed: &Seed, count: u32, length: u32) -> Vec<Node> {
    let mut heads = Vec::with_capacity(count as usize);
    let mut first = 0;
    while first < count {
        let ends = hash::chain_end_lanes(&seed.0, Lanes::counting(first, 1));
        let left = (count - first) as usize;
        let lanes = if left < LANES { left } else { LANES };
        walk_lanes(ends, length).append_lanes(lanes, &mut heads);
        first += LANES as u32;
    }
    heads
}

impl Chains {
    /// Builds `count` chains, a power of two, each with `length` secrets, which is at least one.
    pub fn generate(seed: Seed, count: u32, length: u32) -> Self {
        let (heads, cached) = if count == 1 {
            // A lone chain gains nothing from lanes, and is about to be used.
            let only = CachedChain::derive(&seed, 0, length);
            let head = hash::step(&only.secrets[length as usize - 1]);
            let mut heads = Vec::new();
            heads.push(head);
            (heads, only)
        } else {
            let none = CachedChain {
                chain: 0,
                secrets: Vec::new(),
            };
            (heads(&seed, count, length), none)
        };
        Self {
            seed,
            length,
            tree: Tree::new(heads),
            cached,
        }
    }

    pub fn root(&self) -> Node {
        self.tree.root()
    }

    /// Derives x(c, j) from the seed.
    pub fn secret(&self, position: Position) -> Node {
        let end = hash::chain_end(&self.seed.0, position.chain);
        walk(end, self.length - position.step)
    }

    /// Looks up x(c, j), after deriving the whole of chain c if it is not the cached one.
    pub fn cached_secret(&mut self, position: Position) -> Node {
        if self.cached.secrets.is_empty() || self.cached.chain != position.chain {
            self.cached = CachedChain::derive(&self.seed, position.chain, self.length);
        }
        self.cached.secrets[(self.length - position.step) as usize]
    }

    /// Attaches the path of `chain` to one of its secrets.
    pub fn open(&self, chain: u32, secret: Node) -> Opening {
        let mut siblings = Vec::new();
        self.tree.append_siblings(chain, &mut siblings);
        Opening {
            secret,
            path: Path(siblings),
        }
    }
}

/// A secret x(c, j), followed by the siblings of its chain's head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub secret: Node,
    pub path: Path,
}

impl Opening {
    /// The encoded size under a tree of the given height.
    pub const fn size(height: usize) -> usize {
        Node::BYTES * (1 + height)
    }

    pub fn read(bytes: &[u8], height: usize) -> Result<Self, Error> {
        error::check_length(bytes, Self::size(height))?;
        Ok(Self {
            secret: Node(read_words(bytes, 0)),
            path: Path::read(bytes, Node::BYTES, height),
        })
    }

    pub fn write(&self, bytes: &mut [u8]) {
        write_words(bytes, 0, &self.secret.0);
        self.path.write(bytes, Node::BYTES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_chain_is_erased() {
        let mut cached = CachedChain::derive(&Seed::from_bytes(&[7; 32]), 0, 5);
        cached.erase();
        assert_eq!(cached.secrets, [Node([0; 8]); 5]);
    }

    #[test]
    #[cfg_attr(not(unix), ignore = "reads /proc/self/mem, Linux only (cryptomania vendor patch)")]
    fn a_drop_erases() {
        let cached = CachedChain::derive(&Seed::from_bytes(&[7; 32]), 0, 5);
        assert!(crate::after_drop::zero(cached, |c| &c.secrets));
    }
}
