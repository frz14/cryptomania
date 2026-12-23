//! Verifier of the Merkle-table VRF from anthropics/crypto-notes, note 000013, `designs/d-hash`
//! (`table-vrf` crate, module `table`). Re-implemented byte for byte from its `src/hash.rs`:
//!
//! ```text
//! leaf   = H(4, salt, slot, secret)
//! parent = H(5, left, right)
//! output = H(6, salt, root, slot, 1, secret, length, message)
//! ```
//!
//! H is SHA-256; integers are big-endian, four bytes, except the message length, which has eight.
//! The hash is passed in, so the program uses the SHA-256 syscall and the tests use `sha2`.

/// Encoded public key: salt (16) then root (32).
pub const PUBLIC_KEY_BYTES: usize = 48;
/// Tree height: 2^20 slots per key.
pub const HEIGHT: usize = 20;
/// Slots per key.
pub const SLOTS: u32 = 1 << HEIGHT;
/// Encoded proof: the slot's 16-byte secret, then 20 siblings from the leaf upwards.
pub const PROOF_BYTES: usize = 16 + HEIGHT * 32;

const LEAF: [u8; 4] = 4u32.to_be_bytes();
const PARENT: [u8; 4] = 5u32.to_be_bytes();
const OUTPUT: [u8; 4] = 6u32.to_be_bytes();
const STEP_ONE: [u8; 4] = 1u32.to_be_bytes();

/// Checks that `proof` opens `slot` under (`salt`, `root`) and returns the slot's output on `message`.
/// Returns `None` for a proof of the wrong length, a slot out of range, or a path that misses the root.
pub fn verify<H: Fn(&[&[u8]]) -> [u8; 32]>(
    hash: H,
    salt: &[u8; 16],
    root: &[u8; 32],
    slot: u32,
    proof: &[u8],
    message: &[u8],
) -> Option<[u8; 32]> {
    if proof.len() != PROOF_BYTES || slot >= SLOTS {
        return None;
    }
    let secret = &proof[..16];
    let slot_bytes = slot.to_be_bytes();
    let mut node = hash(&[&LEAF, salt, &slot_bytes, secret]);
    let mut index = slot;
    for level in 0..HEIGHT {
        let sibling = &proof[16 + 32 * level..16 + 32 * (level + 1)];
        node = if index % 2 == 0 {
            hash(&[&PARENT, &node, sibling])
        } else {
            hash(&[&PARENT, sibling, &node])
        };
        index /= 2;
    }
    if &node != root {
        return None;
    }
    let length = (message.len() as u64).to_be_bytes();
    Some(hash(&[&OUTPUT, salt, root, &slot_bytes, &STEP_ONE, secret, &length, message]))
}
