# Table VRFs in Rust

A table VRF commits to a table of secrets for numbered *slots*, and to prove an output it opens one of those secrets. The crate implements three such VRFs, taken from sections 1 and 3 of [the design](../README.md), at 2^20 slots on SHA-256. The *Merkle table* puts one secret for each slot under a Merkle root, and its slots may be opened in any order. The *chain tree* is a Merkle tree over 1,024 hash chains of 1,024 secrets each, where every secret hashes to the one before it. A *position* is one step of one chain, and a *layout* assigns the slots to positions. Slots of the chain tree are opened in order, or nearly so. The *spend-on-win lottery* elects leaders. It spends a secret of a chain for each win rather than for each slot, and opens only winning slots. The crate emits the same bytes as [the C prototype](../c/README.md) in `../c`, and carries its own SHA-256. It borrows only the erasing of secrets from [vrf-primitives](../../../code/primitives/README.md).

The lottery ([section 3 of the design](../README.md#3-the-spend-on-win-lottery)) cuts the slots into *windows*, and gives each window its own run of consecutive positions on one chain. A *beacon* is a public random string, and an *epoch* is a run of slots in one window that share a beacon. Before the beacons, the *owner* of a key registers it together with an *account*, the owner's identity on a ledger, and with its *terms*. The terms fix the lengths of windows and epochs, the number of positions in a window, the number of chains and a *cap* on the rate of winning. A *draw* is the output of a position on the account, the epoch and the beacon, read as a fraction. The owner's *schedule* runs through each window, one position after another. A first draw gives the *gap*, the number of slots to skip, and the slot reached is a *candidate* if it lies within the epoch. The schedule then goes on from the next slot with the next position. If the gap leaves the epoch, the same position draws again in the window's next epoch. A candidate's value is the cap times a second draw, and the candidate wins if that value is below the owner's rate, which is at most the cap. The proof of a win is a *ticket*, which opens the candidate's position.

A good order for reading begins with `src/hash.rs`, where every hash input is found, then goes on to `src/node.rs`, `src/merkle.rs`, `src/table.rs`, `src/chains.rs`, `src/chain_tree.rs` and `src/lottery/mod.rs`. Loops are written over indices, as that form translates to Lean. The library uses `unsafe` only in `src/sha256/x86.rs`. That file detects whether BMI2, AVX2 or AVX-512 is present, and then calls the portable compression function compiled for that feature. Building with the feature `portable` drops the file.

## Running it

```sh
cargo test
cargo test --features portable    # the same, with no unsafe code
cargo bench --bench timing
tests/data/regenerate.sh    # remakes the vectors; needs gcc and Python
```

The tests require seven keys at the full size of 2^20 slots, 110 openings of slots in the Merkle table and the chain tree, 597 tickets and 286 gaps to agree with the C. The gaps come from pairs of adjacent draws, one on each side of a point at which the gap changes. The vectors consist of the keys and a seventh of the rest of the C's seeded run, all of which `../ref.py` also reproduces with its hash inputs re-encoded. The tests also check SHA-256 against known answers, outputs on a message of over 4 GiB, lotteries with extreme terms, such as windows of a single slot, and comparisons, clones and formatting. With sample proofs, the tests make sure that a wrong length is rejected, as is any flipped bit of the proof, key or slot. [The record of mutants](../../../results/mutants-table.txt) counts the small changes to the source that the tests refuse, and [the list of survivors](../../../mutants-survivors.txt) gives a reason for each of the others.

## Proofs

Charon and Aeneas translate the crate to Lean according to `translate.toml`. The design's *model* is its description in Lean, in the folder [Vrf/Hash](../../../lean/Vrf/Hash), and is what the security theorems are about. The proofs that connect the translation to the model are called the *tie*. [The crate's calls are proved](../../../lean/ties/VrfRefine/TableVrf/Statement.lean) to return the values of the design's model, without panicking, for any hash. The calls concerned are the parsers and verifiers, on all byte strings, together with key generation, evaluation, proving, gaps and the schedule. Comparisons and clones are proved to read all fields. The games for uniqueness, for *bias* (the owner's power to steer its outputs towards wanted values) and for pseudorandomness, played with the code, then have the model's values once a random oracle stands in for the hash, and further theorems, called [pins](../../../lean/ties/VrfRefine/TableVrf/Pins.lean), fix that these games are played with the crate's calls. [The hash module is proved](../../../lean/ties/VrfRefine/TableVrfHash/Statement.lean) to compute SHA-256 on the model's strings. The lottery's game on pseudorandomness includes no corruption, and in its game on bias all keys register before the beacons. Which error its verifier returns is tested, not proved, and the claims leave out an owner whose beacons change with no call in between of `seek_window`, which moves the schedule to the start of a window ([the tie](../../../lean/TIES.md#table-vrfs)).

The translation reads the build with the feature `portable`. It skips formatting, erasing, the derived traits of errors, the derived `Hash` of slots, the debug assertions and `src/sha256/x86.rs`. A test checks that each of that file's builds that the processor supports agrees with the portable code. [A script](../../../lean/ties/test/table-vrf-run.sh) plays all the vectors on the translation, and a sample on the model.

## Timings

A cell shows median milliseconds as **Rust / C**, on one core of a virtual 2.8 GHz Cascade Lake Xeon. Each of those times is the best of five runs in which the two programs alternated. [bench.sh](../../../code/bench.sh) performs the runs, and the results appear in [bench.out](bench.out). Other guests ran on the same host, and the middle run took up to 1.6 times as long. The C ran 1.1 to 1.4 times as long as it did in `../c/bench.out`, which was made on [another machine](../../../model/timings.md), and load did not slow the two programs equally. The Rust build uses Cargo's default release settings. The C is compiled with `gcc -O2 -march=native`.

A *cached* prover keeps part of its key expanded: the top ten levels of the Merkle table, or the tree and the current chain of the other designs. The chain tree is timed in the layout that puts 1,024 consecutive slots on each chain. The column *Verify* is for a random slot or win. The slowest verification is at the last step of a chain in the chain tree, and in a lottery it is for the last position of the last window, spent near that window's end. In the first lottery a single beacon serves all slots. The last two rows have a new beacon in each slot, with the windows on one chain or spread over eight chains under a Merkle tree.

| Design | Proof | Key generation | Prove, cached | Verify | Slowest verification |
|---|---|---|---|---|---|
| Merkle table | 656 B | 160 / 130 | 0.14 / 0.12 | 0.016 / 0.011 | 0.016 / 0.011 |
| Chain tree | 352 B | 32 / 24 | 0.0013 / 0.00051 | 0.17 / 0.13 | 0.33 / 0.23 |
| Lottery, one beacon | 32 B | 0.40 / 0.34 | 0.0022 / 0.0019 | 0.25 / 0.23 | 0.74 / 0.62 |
| Lottery, a beacon in each slot | 32 B | 0.82 / 0.64 | 0.48 / 0.38 | 0.98 / 0.62 | 2.1 / 1.1 |
| The same, with eight chains | 128 B | 0.24 / 0.30 | 0.49 / 0.36 | 0.28 / 0.15 | 0.53 / 0.28 |

Rust spent 1.1 to 1.9 times as long as C on verification in these runs. Proving in a lottery includes finding the win, which runs to about 1,000 draws when each slot has a beacon. Key generation in the last row is faster in Rust only because it postpones caching the first chain until that chain is used.

## Constant time

These checks are valid for rustc 1.99.1 on x86-64. `cargo test` does not rerun them.

- A [taint run](../../../code/taint/README.md) marks the seed as secret. Valgrind runs the release build, both with AVX2 and with the portable code; steptaint runs the AVX-512 form of the hash. They found no secret-dependent branch, address or division in key generation, in the proofs and outputs of the Merkle table and the chain tree, or in the lottery's draws and gaps. The only [reports](../../../results/taint-d-hash.txt) were of four planted leaks, of the schedule and its choice of beacons, and of the result of the test for a win.
- The owner's computation of the gap and its test for a win were also inspected in disassembly. Neither performs a division. The gap branches on nothing but its loop counter, and in the test the only branch on a secret is the one on its result.
- Just as in the C, the lottery's schedule is **not** constant-time. Its timing can reveal how many candidates an epoch holds and whether its last slot is a candidate. When each slot has its own beacon, that shows whether the slot is a candidate.

Verifiers and `==` are not constant-time.

## Limits

Dropping long-lived secrets (`Seed`, the three `SecretKey`s, `Candidate`) erases them. Stacks and temporaries are not erased. Like the C prototype, the crate provides no forward security, does not authenticate beacons and does not implement the schemes in sections 4 to 6 of the design. The caller provides the seed, which must not serve a second key, because two keys from the same seed share their chains. A proof opens its slot for every message. In the chain tree and the lottery it opens all earlier positions of its chain too, and the crate puts no constraint on the order of openings. An encoded key leaves its layout, terms and account unbound, so the protocol has to fix them. An owner left free to pick them later would have two outputs for a slot, or could aim its wins.

Unlike the C, the lottery returns an error when a beacon is missing, and it needs only the beacons in the ticket's window. It has none of the C's fixed limits on chains and positions, but it will not accept a window with more positions than slots.

The note pins Rust 1.99.1 in its `rust-toolchain.toml`. Under that version the tests pass on x86-64, and on AArch64, which runs the portable code. Under Rust 1.89 they pass on x86-64 too.
