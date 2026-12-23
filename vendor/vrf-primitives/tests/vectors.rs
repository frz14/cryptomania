//! Computes the values of `vectors.txt`, which the Lean translation replays. `WRITE=1` writes the file.

use vrf_primitives::aes::{aes128, aes256};
use vrf_primitives::ascon::State;
use vrf_primitives::field::{clmul, mul};
use vrf_primitives::keccak::Xof;
use vrf_primitives::keccak8::{Portable, Xof8};

#[test]
fn vectors() {
    let mut text = String::new();
    let mut line = |name: &str, bytes: &[u8]| {
        text += &format!("{name} = {}\n", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
    };
    let mut coins = Xof::shake128().with(b"vectors").finish();
    for (name, xof) in [("shake128", Xof::shake128()), ("shake256", Xof::shake256())] {
        let message: [u8; 350] = coins.read();
        line(&format!("{name} message"), &message);
        line(&format!("{name} output"), &xof.with(&message).finish().read::<300>());
    }

    let message: [[u8; 64]; 23] = std::array::from_fn(|_| coins.read());
    let mut eight = Xof8::shake128();
    message.iter().for_each(|stripe| eight.absorb_stripe::<Portable>(stripe));
    let mut output = eight.finish_with(&[0xabcdef; 8], 2);
    line("eight message", message.as_flattened());
    line("eight output", [(); 23].map(|_| output.squeeze_stripe::<Portable>()).as_flattened());

    let [low, high, block, left, right] = [(); 5].map(|_| u128::from_le_bytes(coins.read()));
    let mut counters = [0; 11];
    aes256(low, high).fill(block, &mut counters);
    line("aes key", [low, high].map(u128::to_le_bytes).as_flattened());
    line("aes block", &block.to_le_bytes());
    line("aes128", &aes128(low).encrypt(block).to_le_bytes());
    line("aes256 counters", counters.map(u128::to_le_bytes).as_flattened());

    line("left", &left.to_le_bytes());
    line("right", &right.to_le_bytes());
    line("clmul", &clmul(left as u64, right as u64).to_le_bytes());
    line("product", &mul(left, right).to_le_bytes());

    let state = State([(); 5].map(|_| u64::from_le_bytes(coins.read())));
    line("ascon state", state.0.map(u64::to_le_bytes).as_flattened());
    line("ascon forwards", state.forwards(0, 12).0.map(u64::to_le_bytes).as_flattened());
    line("ascon backwards", state.backwards(3, 11).0.map(u64::to_le_bytes).as_flattened());

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors.txt");
    if std::env::var_os("WRITE").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    assert_eq!(text, std::fs::read_to_string(path).unwrap());
}
