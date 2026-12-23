//! The Merkle table and the chain tree reject tampered and malformed input.

mod common;

use common::assert_tamper_proof;
use table_vrf::chain_tree::{self, Layout};
use table_vrf::{Error, SLOTS, Seed, Slot, table};

const SAMPLE_SLOTS: [u32; 5] = [0, 1023, 1024, 777_777, SLOTS - 1];

#[test]
fn slots_are_bounded() {
    assert_eq!(Slot::new(SLOTS), Err(Error::SlotOutOfRange));
}

#[test]
fn table_rejects_tampering() -> Result<(), Error> {
    let key = table::SecretKey::generate(Seed::from_bytes(&[1; 32]));
    let verify = |key: &[u8], slot, proof: &[u8]| {
        let proof = table::Proof::from_bytes(proof)?;
        table::PublicKey::from_bytes(key)?.verify(Slot::new(slot)?, b"m", &proof)
    };
    for index in SAMPLE_SLOTS {
        let slot = Slot::new(index)?;
        let (public_key, proof) = (key.public_key().to_bytes(), key.prove(slot).to_bytes());
        assert_tamper_proof(&public_key, index, &proof, verify);

        let output = verify(&public_key, index, &proof)?;
        assert_eq!(output, key.evaluate(slot, b"m"));
        assert_ne!(output, key.evaluate(slot, b"m\0"));
    }
    Ok(())
}

#[test]
fn chain_tree_rejects_tampering() -> Result<(), Error> {
    for layout in [Layout::Consecutive, Layout::Interleaved] {
        let mut key = chain_tree::SecretKey::generate(Seed::from_bytes(&[2; 32]), layout);
        let verify = |key: &[u8], slot, proof: &[u8]| {
            let proof = chain_tree::Proof::from_bytes(proof)?;
            chain_tree::PublicKey::from_bytes(key, layout)?.verify(Slot::new(slot)?, b"m", &proof)
        };
        for index in SAMPLE_SLOTS {
            let slot = Slot::new(index)?;
            let (public_key, proof) = (key.public_key().to_bytes(), key.prove(slot).to_bytes());
            assert_tamper_proof(&public_key, index, &proof, verify);

            let output = verify(&public_key, index, &proof)?;
            assert_eq!(output, key.evaluate(slot, b"m"));
            assert_ne!(output, key.evaluate(slot, b"m\0"));
        }
    }
    Ok(())
}
