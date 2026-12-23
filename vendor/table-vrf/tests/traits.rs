//! Comparisons, clones and formatting of the public types.

use std::collections::HashSet;
use std::fmt::Debug;

use table_vrf::chain_tree::{self, Layout};
use table_vrf::lottery::{self, Account, Beacons, Rate, Shape, Terms, Ticket};
use table_vrf::{Error, SLOTS, Seed, Slot, table};

const ACCOUNT: Account = Account([9; 32]);

/// Checks that values read from `size` bytes are equal just when all bytes are, and that a clone
/// is equal and writes the same bytes.
fn assert_compares_all_bytes<T: Clone + Debug + PartialEq>(
    size: usize,
    read: impl Fn(&[u8]) -> Result<T, Error>,
    write: impl Fn(&T) -> Vec<u8>,
) {
    let bytes: Vec<u8> = (0..size).map(|i| (7 * i + 1) as u8).collect();
    let value = read(&bytes).unwrap();
    assert_eq!(value, read(&bytes).unwrap());
    assert_eq!(value, value.clone());
    assert_eq!(write(&value.clone()), bytes);
    for at in 0..size {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        let other = read(&changed).unwrap();
        assert_ne!(value, other);
        assert_ne!(format!("{value:?}"), format!("{other:?}"));
    }
}

/// Checks that each value equals its clone and no other value in the list.
fn assert_distinct<T: Clone + Debug + PartialEq>(values: &[T]) {
    for (i, a) in values.iter().enumerate() {
        for (j, b) in values.iter().enumerate() {
            assert_eq!(*a == b.clone(), i == j, "{a:?} {b:?}");
            assert_eq!(format!("{a:?}") == format!("{b:?}"), i == j);
        }
    }
}

#[test]
fn keys_and_proofs_are_compared_on_all_bytes() {
    use chain_tree::{Proof as ChainProof, PublicKey as ChainKey};
    let terms = Terms::PER_SLOT_EIGHT_CHAINS;
    assert_compares_all_bytes(48, table::PublicKey::from_bytes, |k| k.to_bytes().into());
    assert_compares_all_bytes(656, table::Proof::from_bytes, |p| p.to_bytes().into());
    let read = |bytes: &[u8]| ChainKey::from_bytes(bytes, Layout::Interleaved);
    assert_compares_all_bytes(32, read, |k| k.to_bytes().into());
    assert_compares_all_bytes(352, ChainProof::from_bytes, |p| p.to_bytes().into());
    let read = |bytes: &[u8]| lottery::PublicKey::from_bytes(bytes, terms, ACCOUNT);
    assert_compares_all_bytes(32, read, |k| k.to_bytes().into());
    let read = |bytes: &[u8]| Ticket::from_bytes(bytes, terms);
    assert_compares_all_bytes(128, read, Ticket::to_bytes);
    let read = |bytes: &[u8]| Ok(Account(bytes.try_into().unwrap()));
    assert_compares_all_bytes(32, read, |a| a.0.into());
}

#[test]
fn keys_are_compared_on_what_the_protocol_fixes() -> Result<(), Error> {
    let layouts = [Layout::Consecutive, Layout::Interleaved];
    assert_distinct(&layouts);
    assert_distinct(&layouts.map(|l| chain_tree::PublicKey::from_bytes(&[1; 32], l).unwrap()));

    let shapes = [
        [4096, 1, 16, 8],
        [8192, 1, 16, 8],
        [4096, 2, 16, 8],
        [4096, 1, 17, 8],
        [4096, 1, 16, 4],
    ]
    .map(|[window_slots, epoch_slots, positions, chains]| Shape {
        window_slots,
        epoch_slots,
        positions,
        chains,
    });
    assert_distinct(&shapes);
    let mut terms = Vec::new();
    for shape in shapes {
        terms.push(Terms::new(shape, Rate::new(1, 1000)?)?);
    }
    terms.push(Terms::new(shapes[0], Rate::new(1, 1001)?)?);
    assert_distinct(&terms);
    assert_eq!(terms[0], Terms::new(shapes[0], Rate::new(2, 2000)?)?);

    let key = |terms, account| lottery::PublicKey::from_bytes(&[1; 32], terms, account).unwrap();
    let mut keys: Vec<_> = terms.iter().map(|&terms| key(terms, ACCOUNT)).collect();
    let mut account = ACCOUNT;
    account.0[31] ^= 1;
    keys.push(key(terms[0], account));
    assert_distinct(&keys);

    let ticket = |terms: Terms| Ticket::from_bytes(&vec![0; terms.ticket_bytes()], terms).unwrap();
    assert_distinct(&[ticket(terms[0]), ticket(terms[4])]);
    Ok(())
}

#[test]
fn rates_are_compared_as_ratios() -> Result<(), Error> {
    let max = u32::MAX;
    assert_eq!(Rate::new(1, 3)?, Rate::new(max / 3, max)?);
    assert_eq!(Rate::new(0, 1)?, Rate::new(0, max)?);
    assert_eq!(Rate::new(1, 1)?, Rate::new(max, max)?);
    // The cross products of the last two agree in their low 32 bits.
    assert_distinct(&[
        Rate::new(max - 1, max)?,
        Rate::new(max - 2, max - 1)?,
        Rate::new(1 << 16, 1 << 17)?,
        Rate::new(1 << 16, 1 << 18)?,
    ]);
    Ok(())
}

#[test]
fn slots_are_ordered_and_hashed_as_numbers() -> Result<(), Error> {
    let numbers = [0, 1, 255, 256, 65_535, 65_536, SLOTS - 1];
    let slots = numbers.map(|n| Slot::new(n).unwrap());
    assert_distinct(&slots);
    for a in slots {
        for b in slots {
            assert_eq!(a.cmp(&b), a.index().cmp(&b.index()));
            assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
        }
    }
    let set: HashSet<_> = slots.iter().chain(&slots).collect();
    assert_eq!(set.len(), slots.len());
    Ok(())
}

#[test]
fn errors_are_told_apart() {
    let length = |expected, actual| Error::Length { expected, actual };
    let errors = [
        length(32, 31),
        length(32, 33),
        length(31, 33),
        Error::SlotOutOfRange,
        Error::InvalidProof,
        Error::InvalidRate,
        Error::InvalidTerms("a"),
        Error::InvalidTerms("b"),
        Error::RateAboveCap,
        Error::MissingBeacon,
        Error::NotScheduled,
        Error::LosingTicket,
    ];
    assert_distinct(&errors);
    let texts: HashSet<_> = errors.iter().map(Error::to_string).collect();
    assert_eq!(texts.len(), errors.len());
    assert_eq!(errors[0].to_string(), "expected 32 bytes, got 31");
}

#[test]
fn a_cloned_candidate_claims_alike() -> Result<(), Error> {
    let terms = Terms::new(Terms::PER_SLOT_EIGHT_CHAINS.shape(), Rate::new(1, 900)?)?;
    let mut key = lottery::SecretKey::generate(Seed::from_bytes(&[3; 32]), terms, ACCOUNT);
    let epochs: Vec<_> = (0..200u8)
        .flat_map(|i| (0..100).map(move |j| [i ^ j; 32]))
        .collect();
    let mut outputs = Vec::new();
    while let Some(candidate) = key.next_candidate(Beacons::starting_at(0, &epochs))? {
        let clone = candidate.clone();
        assert_eq!(clone.slot(), candidate.slot());
        for rate in [terms.cap(), Rate::new(1, 2000)?, Rate::new(1, 899)?] {
            assert_eq!(clone.claim(rate), candidate.claim(rate));
        }
        outputs.push(clone.claim(terms.cap())?.unwrap().0);
    }
    assert!(outputs.len() > 5);
    assert_distinct(&outputs);
    Ok(())
}

/// Both forms of `Debug` print a secret value's name, its public key if it has one, and no more.
#[test]
fn debug_output_shows_no_secret() -> Result<(), Error> {
    fn check(value: &impl Debug, name: &str, public_key: Option<&dyn Debug>) {
        let squeeze = |text: String| text.replace([' ', '\n', ','], "");
        let shown = public_key.map_or(String::new(), |key| format!("public_key:{key:?}"));
        let expected = squeeze(format!("{name}{{{shown}..}}"));
        assert_eq!(squeeze(format!("{value:?}")), expected);
        assert_eq!(squeeze(format!("{value:#?}")), expected);
    }
    let seed = || Seed::from_bytes(&[3; 32]);
    check(&seed(), "Seed", None);
    let key = table::SecretKey::generate(seed());
    check(&key, "SecretKey", Some(&key.public_key()));
    let mut key = chain_tree::SecretKey::generate(seed(), Layout::Consecutive);
    key.prove(Slot::new(5)?);
    check(&key, "SecretKey", Some(&key.public_key()));
    let mut key = lottery::SecretKey::generate(seed(), Terms::ONE_BEACON, ACCOUNT);
    let candidate = key.next_candidate(Beacons::starting_at(0, &[[2; 32]]))?;
    check(&key, "SecretKey", Some(&key.public_key()));
    check(&candidate.unwrap(), "Candidate", None);
    Ok(())
}
