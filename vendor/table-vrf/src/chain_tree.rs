//! The chain tree (section 1), with 1,024 chains of length 1,024.
//!
//! The public key is the Merkle root of the chains' heads. A proof exposes its own position **and
//! all earlier positions of its chain**, so slots must be opened in an order that the [`Layout`]
//! allows. The crate does not enforce this.
//!
//! ```
//! use table_vrf::chain_tree::{Layout, SecretKey};
//! use table_vrf::{Seed, Slot};
//!
//! # let random_bytes = [7; 32];
//! let mut key = SecretKey::generate(Seed::from_bytes(&random_bytes), Layout::Consecutive);
//! let slot = Slot::new(1234)?;
//! let proof = key.prove(slot);
//!
//! let output = key.public_key().verify(slot, b"message", &proof)?;
//! assert_eq!(output, key.evaluate(slot, b"message"));
//! # Ok::<(), table_vrf::Error>(())
//! ```

use std::fmt;

use crate::chains::{self, Chains, Opening, Position};
use crate::node::{Node, read_words};
use crate::{Error, Output, SLOTS, Seed, Slot, error, hash};

/// The design's h.
const HEIGHT: usize = 10;
const CHAINS: u32 = 1 << HEIGHT;
/// The design's L.
const CHAIN_LENGTH: u32 = SLOTS / CHAINS;

/// The assignment of slots to positions (section 2).
///
/// The encoded key does not bind its layout, so **the protocol must fix it**. An owner who could
/// choose would have two outputs for a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Each chain holds 1,024 consecutive slots, and slots are opened in order.
    Consecutive,
    /// Slot t is on chain t mod 1,024, and may be opened up to 1,023 slots late.
    Interleaved,
}

impl Layout {
    fn position(self, slot: Slot) -> Position {
        let slot = slot.0;
        let (chain, earlier) = match self {
            Self::Consecutive => (slot / CHAIN_LENGTH, slot % CHAIN_LENGTH),
            Self::Interleaved => (slot % CHAINS, slot / CHAINS),
        };
        Position {
            chain,
            step: earlier + 1,
        }
    }
}

/// A seed, with its tree cached in 64 KiB.
///
/// A consecutive key also caches its current chain in 32 KiB, and so its methods take `&mut self`.
pub struct SecretKey {
    chains: Chains,
    layout: Layout,
}

impl SecretKey {
    /// Derives a key, which hashes every chain.
    pub fn generate(seed: Seed, layout: Layout) -> Self {
        let chains = Chains::generate(seed, CHAINS, CHAIN_LENGTH);
        Self { chains, layout }
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            root: self.chains.root(),
            layout: self.layout,
        }
    }

    /// The slot's output on `message`. Without a proof, it exposes no other output.
    pub fn evaluate(&mut self, slot: Slot, message: &[u8]) -> Output {
        let position = self.layout.position(slot);
        let secret = self.secret(position);
        self.public_key().output(position, &secret, message)
    }

    /// Opens the slot and the earlier slots of its chain, for every message.
    pub fn prove(&mut self, slot: Slot) -> Proof {
        let position = self.layout.position(slot);
        let secret = self.secret(position);
        Proof(self.chains.open(position.chain, secret))
    }

    fn secret(&mut self, position: Position) -> Node {
        match self.layout {
            Layout::Consecutive => self.chains.cached_secret(position),
            // The next slot is on another chain, so a cache would not help.
            Layout::Interleaved => self.chains.secret(position),
        }
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

/// A Merkle root, and the layout under which it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    root: Node,
    layout: Layout,
}

impl PublicKey {
    /// The encoded size.
    pub const BYTES: usize = Node::BYTES;

    /// Decodes a key. The layout must come from the protocol, and not from the key's owner.
    pub fn from_bytes(bytes: &[u8], layout: Layout) -> Result<Self, Error> {
        error::check_length(bytes, Self::BYTES)?;
        let root = Node(read_words(bytes, 0));
        Ok(Self { root, layout })
    }

    /// Encodes the root alone.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        self.root.to_bytes()
    }

    /// Checks that `proof` opens `slot`, and returns the slot's output on `message`.
    pub fn verify(&self, slot: Slot, message: &[u8], proof: &Proof) -> Result<Output, Error> {
        let position = self.layout.position(slot);
        let head = chains::walk(proof.0.secret, position.step);
        if proof.0.path.climb(position.chain, head) != self.root {
            return Err(Error::InvalidProof);
        }
        Ok(self.output(position, &proof.0.secret, message))
    }

    fn output(&self, position: Position, secret: &Node, message: &[u8]) -> Output {
        let Position { chain, step } = position;
        Output(hash::chain_output(&self.root, chain, step, secret, message))
    }
}

/// A position's secret x(c, j) and the ten siblings of its chain's head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof(Opening);

impl Proof {
    /// The encoded size.
    pub const BYTES: usize = Opening::size(HEIGHT);

    /// Decodes a proof. Only a wrong length is an error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(Opening::read(bytes, HEIGHT)?))
    }

    /// Encodes the secret, and then the siblings from the head upwards.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        self.0.write(&mut bytes);
        bytes
    }
}
