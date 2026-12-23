//! Times the same operations as the C prototype's `vrf bench`, including encoding and decoding.

use std::hint::black_box;
use std::time::Instant;
use std::{array, iter};

use table_vrf::chain_tree::{self, Layout};
use table_vrf::lottery::{self, Account, Beacons, Candidate, Rate, Terms, Ticket};
use table_vrf::{Error, SLOTS, Seed, Slot, table};

const MESSAGE: &[u8] = &[0; 32];
const ACCOUNT: Account = Account([9; 32]);

fn main() -> Result<(), Error> {
    println!("Median ms (10th to 90th percentile), on 32-byte messages.");
    bench_table()?;
    bench_chain_tree()?;
    let beacons: Vec<_> = (0..SLOTS).map(distinct_bytes).collect();
    for (name, terms) in [
        ("one beacon", Terms::ONE_BEACON),
        (
            "a beacon in each slot, one chain",
            Terms::PER_SLOT_ONE_CHAIN,
        ),
        (
            "a beacon in each slot, eight chains",
            Terms::PER_SLOT_EIGHT_CHAINS,
        ),
    ] {
        println!("lottery, {name}:");
        bench_lottery(terms, Beacons::starting_at(0, &beacons))?;
    }
    Ok(())
}

fn bench_table() -> Result<(), Error> {
    println!("Merkle table:");
    time("key generation", (0..21).map(seed), |seed| {
        Ok(table::SecretKey::generate(seed))
    })?;

    let key = table::SecretKey::generate(seed(0));
    let prove = |slot| key.prove(slot).to_bytes();
    time("prove, cached", slots(0, 648_055), |slot| {
        Ok((key.evaluate(slot, MESSAGE), prove(slot)))
    })?;

    let proofs = slots(0, 648_055).map(|slot| (slot, prove(slot)));
    time("verify", proofs.collect::<Vec<_>>(), |(slot, proof)| {
        key.public_key()
            .verify(slot, MESSAGE, &table::Proof::from_bytes(&proof)?)
    })
}

fn bench_chain_tree() -> Result<(), Error> {
    println!("chain tree:");
    let generate = |seed| Ok(chain_tree::SecretKey::generate(seed, Layout::Consecutive));
    time("key generation", (0..51).map(seed), generate)?;

    let mut key = generate(seed(0))?;
    for (name, stride) in [("prove, cached", 1), ("prove, entering a new chain", 1024)] {
        time(name, slots(0, stride), |slot| {
            Ok((key.evaluate(slot, MESSAGE), key.prove(slot).to_bytes()))
        })?;
    }

    let public_key = key.public_key();
    for (name, slots) in [
        ("verify, random slot", slots(0, 648_055)),
        ("verify, slowest slot", slots(1023, 1024)),
    ] {
        let proofs = slots.map(|slot| (slot, key.prove(slot).to_bytes()));
        time(name, proofs, |(slot, proof)| {
            public_key.verify(slot, MESSAGE, &chain_tree::Proof::from_bytes(&proof)?)
        })?;
    }
    Ok(())
}

fn bench_lottery(terms: Terms, beacons: Beacons<'_>) -> Result<(), Error> {
    let generate = |seed| Ok(lottery::SecretKey::generate(seed, terms, ACCOUNT));
    time("key generation", (0..1001).map(seed), generate)?;

    let mut key = generate(seed(0))?;
    let wins = play(&mut key, beacons)?;
    time_each(
        "find and prove a win, cached (mean of a life)",
        wins.len(),
        0..11,
        |_| {
            key.seek_window(Slot::new(0)?);
            while let Some(candidate) = key.next_candidate(beacons)? {
                black_box(ticket(&candidate, terms));
            }
            Ok(())
        },
    )?;

    let time_verify = |name, key: lottery::PublicKey, terms, wins: &[Candidate]| {
        let tickets = wins.iter().map(|win| (win.slot(), ticket(win, terms)));
        time(
            name,
            tickets.cycle().take(wins.len().max(1001)),
            |(slot, ticket)| {
                key.verify(
                    slot,
                    terms.cap(),
                    beacons,
                    &Ticket::from_bytes(&ticket, terms)?,
                )
            },
        )
    };
    time_verify("verify, random win", key.public_key(), terms, &wins)?;

    // The slowest ticket spends the last position at the end of the last window. As in the C, a
    // higher cap makes one.
    let shape = terms.shape();
    let terms = Terms::new(shape, Rate::new(shape.positions, shape.window_slots)?)?;
    for attempt in 0.. {
        let mut key = lottery::SecretKey::generate(seed(attempt), terms, ACCOUNT);
        key.seek_window(Slot::new(SLOTS - 1)?);
        let wins = play(&mut key, beacons)?;
        if let Some(last @ [win]) = wins.get(shape.positions as usize - 1..)
            && win.slot().index() >= SLOTS - shape.window_slots / 100
        {
            time_verify("verify, slowest possible", key.public_key(), terms, last)?;
            break;
        }
    }
    Ok(())
}

fn play(key: &mut lottery::SecretKey, beacons: Beacons<'_>) -> Result<Vec<Candidate>, Error> {
    iter::from_fn(|| key.next_candidate(beacons).transpose()).collect()
}

fn ticket(candidate: &Candidate, terms: Terms) -> Vec<u8> {
    let Ok(Some((_, ticket))) = candidate.claim(terms.cap()) else {
        unreachable!("every candidate wins at the cap");
    };
    ticket.to_bytes()
}

fn distinct_bytes(index: u32) -> [u8; 32] {
    array::from_fn(|i| index.to_le_bytes()[i % 4])
}

fn seed(index: u32) -> Seed {
    Seed::from_bytes(&distinct_bytes(index))
}

fn slots(first: u32, stride: u32) -> impl Iterator<Item = Slot> {
    (0..2001).map(move |i| Slot::new((first + i * stride) % SLOTS).unwrap())
}

fn time<I, O>(
    name: &str,
    inputs: impl IntoIterator<Item = I>,
    call: impl FnMut(I) -> Result<O, Error>,
) -> Result<(), Error> {
    time_each(name, 1, inputs, call)
}

/// Takes a sample for each input, where one call does `operations` operations.
fn time_each<I, O>(
    name: &str,
    operations: usize,
    inputs: impl IntoIterator<Item = I>,
    mut call: impl FnMut(I) -> Result<O, Error>,
) -> Result<(), Error> {
    let mut samples = Vec::new();
    for input in inputs {
        let start = Instant::now();
        black_box(call(black_box(input))?);
        samples.push(1e3 * start.elapsed().as_secs_f64() / operations as f64);
    }
    samples.sort_by(f64::total_cmp);
    let [low, median, high] = [1, 5, 9].map(|tenths| samples[samples.len() * tenths / 10]);
    println!("  {name:<46} {median:9.5}  ({low:.5} to {high:.5})");
    Ok(())
}
