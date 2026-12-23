//! Helpers for the integration tests.

use table_vrf::{Error, Output};

/// Checks that `verify(key, slot, proof)` accepts these arguments, and that it rejects them with
/// any one bit flipped, or with a key or proof of another length.
pub fn assert_tamper_proof(
    key: &[u8],
    slot: u32,
    proof: &[u8],
    verify: impl Fn(&[u8], u32, &[u8]) -> Result<Output, Error>,
) {
    verify(key, slot, proof).unwrap();
    for bit in 0..u32::BITS {
        verify(key, slot ^ (1 << bit), proof).unwrap_err();
    }
    for key in bit_flips(key) {
        assert_eq!(verify(&key, slot, proof), Err(Error::InvalidProof));
    }
    for proof in bit_flips(proof) {
        assert_eq!(verify(key, slot, &proof), Err(Error::InvalidProof));
    }
    for (key, error) in other_lengths(key) {
        assert_eq!(verify(&key, slot, proof), Err(error));
    }
    for (proof, error) in other_lengths(proof) {
        assert_eq!(verify(key, slot, &proof), Err(error));
    }
}

fn bit_flips(bytes: &[u8]) -> impl Iterator<Item = Vec<u8>> {
    (0..8 * bytes.len()).map(|bit| {
        let mut flipped = bytes.to_vec();
        flipped[bit / 8] ^= 1 << (bit % 8);
        flipped
    })
}

fn other_lengths(bytes: &[u8]) -> impl Iterator<Item = (Vec<u8>, Error)> {
    let expected = bytes.len();
    let lengths = (0..=2 * expected).filter(move |&actual| actual != expected);
    lengths.map(move |actual| {
        let mut resized = bytes.to_vec();
        resized.resize(actual, 0);
        (resized, Error::Length { expected, actual })
    })
}
