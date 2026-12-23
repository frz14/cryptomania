//! The standard building blocks that the crates of this note share, in portable Rust. Only [`mxcsr`] has unsafe code.
//!
//! The source neither branches on data nor indexes memory by it. The field products take constant time where
//! integer multiplication does. The states of these functions are not erased.

pub mod aes;
pub mod ascon;
pub mod field;
pub mod keccak;
pub mod keccak8;
pub mod mxcsr;
pub mod secret;
