# vrf-primitives

This crate collects the standard building blocks that the other five Rust crates of this note share. It is written in portable Rust, which is safe but for two blocks of assembly in `mxcsr`, and has no dependencies. Charon and Aeneas translate all but the last two modules below to Lean, and a proof shows that this translation computes the building blocks.

Three modules are generic over a trait, so that other crates can supply their own implementations. `Permute` is Keccak-f[1600] on eight states, and `Block` is an AES block with its rounds. `Lane` is one of the five lanes of Ascon's state, read as 64 elements of a commutative ring of characteristic 2, so that the same code computes on bits or evaluates the rounds as polynomials over a larger field.

| Module | Contents |
| --- | --- |
| `keccak` | Keccak-f[1600], SHAKE128 and SHAKE256 (FIPS 202) |
| `keccak8` | eight interleaved SHAKE128 streams, over any implementation of the permutation (`Permute`) |
| `aes` | AES-128 and AES-256 encryption (FIPS 197), also of the blocks nonce XOR i, over any implementation of the rounds (`Block`) |
| `field` | carry-less products and GF(2^128) |
| `ascon` | the twelve rounds of the Ascon permutation (NIST SP 800-232), forwards and backwards, over any `Lane`; the two directions undo each other on bits |
| `secret` | `erase`, which overwrites a secret that is about to be dropped |
| `mxcsr` | `set_flags!`, which sets the exception flags of the x86 register MXCSR until its block ends |

One crate implements `Permute` by compiling this crate's permutation with AVX2 or AVX-512, and another implements `Block` with AES-NI. Each of these crates tests that its version agrees with the portable one. The streams of `keccak8` take their input in words of eight bytes, and the *last word* is the shorter piece with which `finish_with` ends it.

The blocks nonce XOR i are not the counter mode of SP 800-38A. Under one key, nonces must differ in a bit above those that the indices use. Calls panic on more than eight blocks at once, on rounds from 12 on, and on a last word of eight bytes or more.

The S-box of `aes` is a circuit of 36 AND, 78 XOR and 4 NOT gates that [sbox.py](sbox.py) derives. It inverts through the subfields GF(16) and GF(4), and shares XOR gates by the heuristic of Boyar and Peralta ("A new combinational logic minimization technique with applications to cryptology", SEA 2010). The carry-less product of `field` uses integer products with gaps for the carries, the method of Pornin's GHASH in BearSSL, and `mxcsr` loads the value that Intel's guidance advises.

The source neither branches on data nor indexes memory by it. [Taint runs](../taint/README.md) mark secrets for a checker, which reports each branch and address that depends on them. The runs in two crates, for the [Ascon VRF](../../designs/d-symmetric/rust/README.md) and the [Ascon ring VRF](../../designs/d-ring/rust/README.md), call each module, as those crates build it, on secrets under Valgrind, and the checker flags nothing in those calls. The field products take constant time where integer multiplication does. The crate keeps no long-lived secrets. Hash states and round keys are temporaries, and are not erased.

On some Intel cores the time of vector multiplications [depends on their operands](../../../000002-fast-p521-p384/writeup/13-constant-time.md#mxcsr-dependent-timing) unless all exception flags of MXCSR are set, so calls of three crates whose machine code has such multiplications begin with `set_flags!`. These calls are never inlined, since the macro orders only memory accesses and, in a caller's body, the compiler could move products out of its reach.

`cargo test` compares results with known answers from NIST's examples, Python's `hashlib` and the GCM specification, tests the limits on sizes, and checks the values of `tests/vectors.txt`. The crate wrote that file itself, for [a script](../../lean/ties/test/primitives-run.sh) that runs the same cases on the translation. [The record of mutants](../../results/mutants-primitives.txt) counts the small changes to the source that the tests refuse; [the list of survivors](../../mutants-survivors.txt) explains each of the rest.

Everything in the crate except `secret` and `mxcsr` is translated to Lean and [proved](../../lean/ties/VrfRefine/Primitives/Statement.lean) to compute FIPS 202, FIPS 197, products of polynomials over F₂ and Ascon's rounds, and to panic beyond the sizes given above but not within them. The proofs of the generic calls cover each implementation of a trait that obeys its laws (`Permutes`, `Rounds` and `Lawful` in the linked statement), which say that each method returns what the trait describes, and the portable implementations obey them. [TIES.md](../../lean/TIES.md#primitives) lists what the proofs take as given.
