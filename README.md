# Cryptomania

Post-quantum verifiable randomness for Solana.

The live randomness oracles on Solana, MagicBlock VRF and ORAO, prove their rolls with elliptic-curve maths (Curve25519 / Ed25519) that a large quantum computer running Shor's algorithm would break. Cryptomania proves each roll with SHA-256 only. The design is the *Merkle table* VRF from [anthropics/crypto-notes, note 000013](https://github.com/anthropics/crypto-notes/tree/main/notes/000013-pq-vrf). Anthropic's note proves it secure in Lean, against quantum attackers, assuming nothing but an ideal hash.

**Try it now (devnet):** https://cryptomania-preview.frzlabs.workers.dev — press *Try a live roll*, or:

```sh
curl -X POST https://cryptomania-preview.frzlabs.workers.dev/api/roll
curl https://cryptomania-preview.frzlabs.workers.dev/api/request/<request>
```

A hosted oracle node answers devnet requests in about 2-3 seconds. The explorer at `/explorer` lists every roll, and `/verify` re-checks any proof in your browser.

| Devnet | Address |
|---|---|
| Program | `CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK` |
| Oracle | `3EXvrzFVLn3sxAYMYLZUvF3xWfCKGenc36YV4HaBbkPp` |
| Coin flip example | `FPr7VQyBeR9FwbXbZZNJhe9xjvgdLCKazk3oH9JoVBwx` |

## How it works

1. **An oracle commits.** It picks a random seed, derives 2^20 secrets (one per *slot*), and publishes a 48-byte key: a salt plus the Merkle root over them.
2. **Your program requests.** The program hands the request the oracle's next unused slot. Once the request's Solana slot is finished, the output is fixed: it mixes the oracle's committed secret with that slot's hash, which nobody knew when the request was sent.
3. **The oracle reveals.** It posts the slot's secret and its Merkle path (656 bytes). The program re-hashes the path, about 21 SHA-256 calls and under 30k compute units. If the path reaches the root, it writes `randomness = H(secret, request, slot hash)`.
4. **Your program gets it.** It arrives by callback (a CPI signed by an identity PDA tied to your requester; check it with `programs/sdk`), or you read the request account.

If the oracle withholds, you cancel after the timeout. You get your fee back plus a penalty from the oracle's stake.

## Repo

| Path | What |
|---|---|
| `programs/cryptomania` | The on-chain program (pinocchio, no_std). |
| `programs/coinflip` | An example consumer: a coin flip settled by callback, with refund if the oracle never answers. |
| `programs/sdk` | Rust helpers for consumer programs (request data, PDAs, callback check). |
| `programs/REVIEW.md` | The money review and its fixes. |
| `programs/tests` | LiteSVM suite. Proofs come from Anthropic's crate, so it checks our verifier against theirs. |
| `ts/` | TypeScript SDK, oracle node and CLI. |
| `site/` | Landing page, docs, explorer and in-browser verifier, plus the hosted devnet oracle node and JSON API (Cloudflare Worker + Durable Object + D1; see `site/README.md`). |
| `vendor/` | Anthropic's `table-vrf` crate, unmodified apart from two build paths (MIT or CC0). |
| `INTERFACE.md` | Wire formats: accounts, instructions, hash encoding. |

## Test

From Git Bash: `sh programs/run-suite.sh` builds every program and runs the LiteSVM suite (27 tests, including one per review finding).

TypeScript: `cd ts && npm test`. Site and hosted node: `cd site && npm test`.

## What "post-quantum" covers here

The randomness proof uses no elliptic curves. Solana's own transaction signatures are still Ed25519, so the chain as a whole is not quantum-proof; what this removes is the oracle's curve key as a way to forge or predict rolls.

Trust model, in short: nobody can know an output before the request lands, and the program rejects any answer that isn't the committed one. An oracle can refuse to answer (it then pays the penalty), and a slot leader colluding with the oracle could try several versions of its slot. Details in `INTERFACE.md`.

## Status

Devnet beta. Not audited. No token. Mainnet needs an audit and an immutable program first.

## Licence

MIT. `vendor/` is Anthropic's crate under MIT or CC0. Cryptomania is an independent project, not made or endorsed by Anthropic.
