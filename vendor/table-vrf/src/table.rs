//! The Merkle table (section 1, with L = 1), whose slots can be opened in any order.
//!
//! Each slot has its own 16-byte secret, and the public key is a salt and the Merkle root of the
//! salted hashes of those secrets. A proof exposes its own slot, and no other.
//!
//! ```
//! use table_vrf::table::{Proof, PublicKey, SecretKey};
//! use table_vrf::{Seed, Slot};
//!
//! # let random_bytes = [7; 32];
//! let key = SecretKey::generate(Seed::from_bytes(&random_bytes));
//! let slot = Slot::new(1234)?;
//! let (key_bytes, proof_bytes) = (key.public_key().to_bytes(), key.prove(slot).to_bytes());
//!
//! let public_key = PublicKey::from_bytes(&key_bytes)?;
//! let output = public_key.verify(slot, b"message", &Proof::from_bytes(&proof_bytes)?)?;
//! assert_eq!(output, key.evaluate(slot, b"message"));
//! # Ok::<(), table_vrf::Error>(())
//! ```

use std::fmt;

use crate::merkle::{Path, Tree};
use crate::node::{Half, LANES, Lanes, Node, read_words, write_words};
use crate::{Error, Output, SLOTS, Seed, Slot, error, hash};

const HALF_BYTES: usize = 16;

/// The height of the whole tree.
const HEIGHT: usize = 20;

/// The number of slots in the subtree that a proof rebuilds. The levels above it are cached.
const SUBTREE_SLOTS: u32 = 1024;

/// A seed, with the top ten levels of its tree cached in 64 KiB.
pub struct SecretKey {
    seed: Seed,
    top: Tree,
    public_key: PublicKey,
}

impl SecretKey {
    /// Derives a key, which hashes the whole table.
    pub fn generate(seed: Seed) -> Self {
        let salt = hash::salt(&seed.0);
        let mut roots = Vec::new();
        for index in 0..SLOTS / SUBTREE_SLOTS {
            roots.push(Subtree::build(&seed, &salt, index).root());
        }
        let top = Tree::new(roots);
        let public_key = PublicKey {
            salt,
            root: top.root(),
        };
        Self {
            seed,
            top,
            public_key,
        }
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// The slot's output on `message`. Without a proof, it exposes no other output.
    pub fn evaluate(&self, slot: Slot, message: &[u8]) -> Output {
        let secret = hash::table_secret(&self.seed.0, slot.0);
        self.public_key.output(slot, &secret, message)
    }

    /// Opens the slot, for every message.
    pub fn prove(&self, slot: Slot) -> Proof {
        let (index, leaf) = (slot.0 / SUBTREE_SLOTS, slot.0 % SUBTREE_SLOTS);
        let subtree = Subtree::build(&self.seed, &self.public_key.salt, index);
        let mut siblings = Vec::with_capacity(HEIGHT);
        subtree.append_siblings(leaf, &mut siblings);
        self.top.append_siblings(index, &mut siblings);
        Proof {
            secret: hash::table_secret(&self.seed.0, slot.0),
            path: Path(siblings),
        }
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// The tree over [`SUBTREE_SLOTS`] consecutive slots. Each lane builds a sixteenth of it.
struct Subtree {
    lower: Tree<Node<Lanes>>,
    upper: Tree,
}

impl Subtree {
    const LANE_SLOTS: u32 = SUBTREE_SLOTS / LANES as u32;

    fn build(seed: &Seed, salt: &Half, index: u32) -> Self {
        let first = index * SUBTREE_SLOTS;
        let mut leaves = Vec::with_capacity(Self::LANE_SLOTS as usize);
        for offset in 0..Self::LANE_SLOTS {
            let slots = Lanes::counting(first + offset, Self::LANE_SLOTS);
            let secrets = hash::table_secret_lanes(&seed.0, slots);
            leaves.push(hash::leaf_lanes(salt, slots, &secrets));
        }
        let lower = Tree::new(leaves);
        let mut roots = Vec::with_capacity(LANES);
        lower.root().append_lanes(LANES, &mut roots);
        let upper = Tree::new(roots);
        Self { lower, upper }
    }

    fn root(&self) -> Node {
        self.upper.root()
    }

    fn append_siblings(&self, leaf: u32, siblings: &mut Vec<Node>) {
        let (lane, offset) = (leaf / Self::LANE_SLOTS, leaf % Self::LANE_SLOTS);
        let mut lower = Vec::new();
        self.lower.append_siblings(offset, &mut lower);
        for level in 0..lower.len() {
            siblings.push(lower[level].lane(lane as usize));
        }
        self.upper.append_siblings(lane, siblings);
    }
}

/// A salt and a Merkle root. Outputs are unique under any key, so keys need no validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    salt: Half,
    root: Node,
}

impl PublicKey {
    /// The encoded size.
    pub const BYTES: usize = HALF_BYTES + Node::BYTES;

    /// Decodes a key. Only a wrong length is an error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        error::check_length(bytes, Self::BYTES)?;
        Ok(Self {
            salt: read_words(bytes, 0),
            root: Node(read_words(bytes, HALF_BYTES)),
        })
    }

    /// Encodes the salt and then the root.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        write_words(&mut bytes, 0, &self.salt);
        write_words(&mut bytes, HALF_BYTES, &self.root.0);
        bytes
    }

    /// Checks that `proof` opens `slot`, and returns the slot's output on `message`.
    pub fn verify(&self, slot: Slot, message: &[u8], proof: &Proof) -> Result<Output, Error> {
        let leaf = hash::leaf(&self.salt, slot.0, &proof.secret);
        if proof.path.climb(slot.0, leaf) != self.root {
            return Err(Error::InvalidProof);
        }
        Ok(self.output(slot, &proof.secret, message))
    }

    fn output(&self, slot: Slot, secret: &Half, message: &[u8]) -> Output {
        Output(hash::table_output(
            &self.salt, &self.root, slot.0, secret, message,
        ))
    }
}

/// A slot's secret and the twenty siblings of its leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    secret: Half,
    path: Path,
}

impl Proof {
    /// The encoded size.
    pub const BYTES: usize = HALF_BYTES + HEIGHT * Node::BYTES;

    /// Decodes a proof. Only a wrong length is an error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        error::check_length(bytes, Self::BYTES)?;
        Ok(Self {
            secret: read_words(bytes, 0),
            path: Path::read(bytes, HALF_BYTES, HEIGHT),
        })
    }

    /// Encodes the secret, and then the siblings from the leaf upwards.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        write_words(&mut bytes, 0, &self.secret);
        self.path.write(&mut bytes, HALF_BYTES);
        bytes
    }
}
