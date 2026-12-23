//! The types that all three schemes share.

use std::fmt;

use vrf_primitives::secret;

use crate::Error;
use crate::node::Node;

/// The number of slots in every key.
pub const SLOTS: u32 = 1 << 20;

/// A slot's number, which is below [`SLOTS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot(pub(crate) u32);

impl Slot {
    /// Checks that `index` is below [`SLOTS`].
    pub fn new(index: u32) -> Result<Self, Error> {
        if index < SLOTS {
            Ok(Self(index))
        } else {
            Err(Error::SlotOutOfRange)
        }
    }

    /// The slot's number.
    pub fn index(self) -> u32 {
        self.0
    }
}

/// The secret from which one key is derived.
///
/// **A seed must serve only one key.** The derivation of secrets names neither the scheme nor its
/// parameters, so two keys from one seed share their chains. The public key of a short lottery
/// chain would then be a secret of a longer one. Key generation consumes the seed for this reason.
///
/// The seed is erased when it, or the key that holds it, is dropped.
pub struct Seed(pub(crate) Node);

impl Seed {
    /// Wraps 32 uniformly random bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Node::from_bytes(bytes))
    }

    fn erase(&mut self) {
        secret::erase(&mut self.0.0);
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.erase();
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seed").finish_non_exhaustive()
    }
}

/// A VRF's output y. Equality is variable-time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output(pub(crate) Node);

impl Output {
    /// The output's 32 bytes.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_is_erased() {
        let mut seed = Seed::from_bytes(&[0xff; 32]);
        seed.erase();
        assert_eq!(seed.0.0, [0; 8]);
    }

    #[test]
    fn outputs_are_compared_on_all_bytes() {
        for at in 0..32 {
            let mut bytes = [0; 32];
            bytes[at] = 1;
            assert_ne!(Output(Node::from_bytes(&bytes)), Output(Node([0; 8])));
        }
    }

    #[test]
    #[cfg_attr(not(unix), ignore = "reads /proc/self/mem, Linux only (cryptomania vendor patch)")]
    fn a_drop_erases() {
        assert!(crate::after_drop::zero(
            Seed::from_bytes(&[0xff; 32]),
            |s| &s.0.0
        ));
    }
}
