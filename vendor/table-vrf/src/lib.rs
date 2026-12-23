//! Table VRFs: post-quantum VRFs that use SHA-256 only as a black box.
//!
//! Each key commits to a table of secrets for 2^20 numbered slots, and a proof opens one secret.
//! Section and theorem numbers refer to the design, which is `../README.md`.
//!
//! | Module         | Use                              | Public key | Proof       |
//! |----------------|----------------------------------|------------|-------------|
//! | [`table`]      | Slots opened in any order        | 48 B       | 656 B       |
//! | [`chain_tree`] | Slots opened in order, or nearly | 32 B       | 352 B       |
//! | [`lottery`]    | Only winning slots are opened    | 32 B       | 32 or 128 B |
//!
//! The lottery's sizes are those of its three constant terms.
//!
//! These are *indexed* VRFs. A proof does not depend on the message, so whoever sees it can
//! evaluate and prove that slot on every message.
//!
//! The crate's `README.md` gives its limits, and says what was
//! checked about constant time.

pub mod chain_tree;
pub mod lottery;
pub mod table;

mod chains;
mod error;
mod hash;
mod merkle;
mod node;
mod sha256;
mod types;
#[cfg(test)]
mod vectors;

pub use error::Error;
pub use types::{Output, SLOTS, Seed, Slot};

#[cfg(test)]
#[path = "../../dropped.rs"]
mod after_drop;
