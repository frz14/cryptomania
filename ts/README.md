# cryptomania (TypeScript)

SDK, oracle node and CLI for the Cryptomania program: verifiable randomness on Solana that relies
only on SHA-256. Byte layouts are in [`../INTERFACE.md`](../INTERFACE.md).

| file | what it is |
|---|---|
| `src/vrf.ts` | proof check, and the oracle's key (`MerkleTable`). Runs in browsers |
| `src/sdk.ts` | PDAs, account decoders, instructions, RPC helpers, `verifyRequest`. Runs in browsers |
| `src/oracle.ts`, `src/oracle-main.ts` | the oracle node |
| `src/cli.ts` | command line |

Needs Node 24 or newer. `npm install`, then run the `.ts` files directly; there is no build output.

## Run an oracle

1. Make a key. The seed file is the whole secret: back it up and keep it private.

   ```
   node src/cli.ts keygen --out ../keys/seed1.bin
   ```

2. Create the oracle and fund its stake. The authority keypair is a normal Solana CLI file.

   ```
   node src/cli.ts init-oracle --authority ../keys/authority.json --seed ../keys/seed1.bin \
     --fee 2000000 --penalty 5000000 --timeout 150 --stake 1000000000
   ```

   Amounts are lamports, the timeout is in slots (50 to 400). The RPC is devnet unless you pass
   `--rpc` or set `CRYPTOMANIA_RPC`.

3. Run the node. Give it a separate payer keypair for transaction fees; it never needs the authority key.

   ```
   CRYPTOMANIA_RPC=https://api.devnet.solana.com \
   CRYPTOMANIA_WS=wss://api.devnet.solana.com \
   CRYPTOMANIA_SEEDS=../keys/seed1.bin \
   CRYPTOMANIA_PAYER=../keys/payer.json \
   node src/oracle-main.ts --authority <authority address>
   ```

   | flag | variable | |
   |---|---|---|
   | `--rpc` | `CRYPTOMANIA_RPC` | required |
   | `--ws` | `CRYPTOMANIA_WS` | optional; new requests are seen sooner |
   | `--seed` (repeat) | `CRYPTOMANIA_SEEDS` (comma separated) | required |
   | `--payer` | `CRYPTOMANIA_PAYER` | required |
   | `--authority` or `--oracle` | `CRYPTOMANIA_AUTHORITY` / `CRYPTOMANIA_ORACLE` | one of them |
   | `--poll-ms` | `CRYPTOMANIA_POLL_MS` | default 1000 |

It logs one JSON line per event. It keeps no state, so restarting it is safe. It always sends
Fulfill in a transaction of its own and the callback afterwards, so a consumer program that reverts
cannot undo the randomness. A failing callback is tried 5 times per run.

**If the node is down past a request's deadline, the requester can cancel and take the penalty.**

Log events that need you: `current_key_not_loaded`, `pending_key_not_loaded`, `no_key_for_request`,
`rotate_key_soon` (90% of the key's 1,048,576 slots used), `fulfill_failed`, and
`slot_hash_unavailable` repeating for the same request (it is too old; only a cancel settles it).

### Rotate to a new key

1. `node src/cli.ts keygen --out ../keys/seed2.bin`
2. Restart the node with **both** seed files (`CRYPTOMANIA_SEEDS=../keys/seed1.bin,../keys/seed2.bin`).
3. `node src/cli.ts rotate-key --authority ../keys/authority.json --seed ../keys/seed2.bin`

The new key takes over 150 slots later (about a minute). Keep the old seed until its requests are
settled. **Always rotate to a fresh `keygen` seed:** the opened slots of an earlier key are public,
and the program only refuses the current and pending keys.

Also: `set-terms` (new requests only), `withdraw` (stops at rent plus locked penalties), `show <address>`.

## Request randomness

```
node src/cli.ts request --payer ../keys/me.json --oracle <oracle address> --wait
node src/cli.ts close <request> --payer ../keys/me.json      # returns the rent
node src/cli.ts cancel <request> --payer ../keys/me.json     # after the deadline, if never fulfilled
```

By default you accept the oracle's terms as read just before sending; `--max-fee`, `--min-penalty`
and `--max-timeout` set your own limits.

From code:

```ts
import { createSolanaRpc } from '@solana/kit';
import { prepareRequest, sendInstructions, waitForRandomness } from './src/sdk.ts';

const rpc = createSolanaRpc(url);
const seed = crypto.getRandomValues(new Uint8Array(32));
const { request, instruction } = await prepareRequest(rpc, { requester, oracle, seed });
await sendInstructions(rpc, requester, [instruction]);
const randomness = await waitForRandomness(rpc, request);
```

### Consumer programs

A callback gets `your data prefix || requester || request || randomness`. Before using it, check that
the first account is a signer at `["identity", <your requester PDA>]` under the Cryptomania program,
and that `requester` is your PDA. Or ignore the callback data and read the request account.

A closed request can be created again with the same seed, and gives a different result. If that
matters, record `requested_at` or `vrf_slot`.

## Don't trust, verify

```
node src/cli.ts verify <request> --rpc <your own RPC>
```

The proof is not stored on chain. `verify` reads the request account (key, slot, slot hash,
randomness), finds the Fulfill transaction in its history, takes the 656-byte proof from the
instruction data and checks it on your machine: the proof leads to the committed root, and the output
over the request's message equals the stored randomness.

What it still trusts: your RPC for the account and history, and the program for the slot hash it
copied from the chain (RPC has no method to recompute it). Verify before closing the account.

## What you are trusting

- Nobody can predict a result before its request lands. The oracle's secrets are committed in
  advance, and the message includes the hash of the slot the request landed in.
- The oracle can withhold. It learns the result one slot after the request. The cost to it is the
  fee it does not get, plus the penalty.
- The validator producing the request's slot sees that hash first. A leader who also runs the oracle
  could bias results, so keep the value at risk per request small.
- Whoever holds the program's upgrade authority can replace it and take stakes and escrowed fees.
- The hash-only construction is proved in note 000013 for Anthropic's Rust crate. This TypeScript and
  the on-chain verifier are separate implementations, checked against that crate's test vectors.

## Tests

```
npm run check   # types
npm test        # vectors, program, node, CLI: about 2 minutes
npm run build   # checks vrf.ts and sdk.ts compile for browsers, without Node types
```

The program tests run the built `../programs/cryptomania/target/deploy/cryptomania.so` in LiteSVM.
The npm `litesvm` package has no Windows binary, so `test/svm-bridge` (Rust, needs `cargo`; first
build takes a few minutes) runs the same engine behind a small local RPC (`test/svm.ts`). WebSocket
subscriptions are faked in the tests; nothing here has run against devnet yet.

## Not done

- No priority fees. On a busy cluster add them before running an oracle with real stake.
- One oracle per node process.
