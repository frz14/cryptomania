# Site and hosted devnet node

One Cloudflare Worker: the pages in `public/`, a JSON API under `/api/`, and an oracle node in a
Durable Object, so requests to the devnet oracle are answered with no machine of your own running.

The node is `ts/src/oracle.ts`, unchanged in behaviour. `src/host.ts` drives it, records what it
answers in D1 and sends the free demo roll. It wakes three ways: a WebSocket push on the oracle
account (the fast path), a 20 s alarm, and a cron every minute that restarts the alarm, and closes
demo rolls 5 minutes after they are answered so their rent comes back.

## API

GET is open to any origin. Errors are `{ "error": "code", "message": "words for a person" }`.

| route | answer |
|---|---|
| `GET /api/stats` | `{cluster, programId, oracle, stakeLamports, feeLamports, penaltyLamports, timeoutSlots, keyRoot, slotsUsed, slotsTotal, answered, answered24h, medianAnswerMs, nodeOnline, lastTickAt}`. Cached 10 s |
| `GET /api/requests?limit=50` | array, newest first, at most 100: `{request, requester, status, requestedSlot, vrfSlot, randomness, fulfillSignature, answerMs, fulfilledAt, demo}` |
| `GET /api/request/:address` | one such object plus `{oracle, salt, root, slotHash, proof}`, or 404 |
| `POST /api/roll` | `{request, signature}`. Then poll `GET /api/request/:request` |
| `POST /api/poke` `{"request": "..."}` | `{request, status}`. Asks the node to look now |

- `status` is `pending`, `fulfilled` or `cancelled`. Times are Unix milliseconds. Byte fields are hex.
- `answerMs` is (answer slot - request slot) x 400 ms.
- `proof`, `randomness` and `slotHash` are null until the request is answered.
- `fulfillSignature` and `answerMs` can be null on an answered request: the node stopped between its
  transaction and its record, or the request was answered before it kept history.
- A closed request can still be checked in the browser from its row:
  `verify(salt, root, vrfSlot, proof, requestMessage(request, slotHash))` equals `randomness`.

Limits: one roll per IP per 15 s, 300 rolls per UTC day, none while the demo wallet holds under
0.05 SOL. Poke and unknown-address lookups: one a second per IP, 5,000 a day in all.

## RPC credits (Helius free plan: 1M a month, 10 requests and 1 send a second)

| what | credits |
|---|---|
| idle: one account read every 20 s | about 130,000 a month |
| one demo roll, with its answer and close | 36 in the tests, about 50 live |
| one request from a program | about 30 |
| WebSocket pushes (2 per 0.1 MB) | under 100 a month |

At the full 300 rolls every day that is about 580,000 a month. Other users of the same key add to it.
A 429 is waited out and retried. A burst of many requests at once is answered at about one a second.

## Run it

```
npm run check                 # types
npm test                      # verifier vectors, API, and the node against the program on LiteSVM (needs cargo)
npm run build                 # wrangler dry run
```

First deploy: `wrangler d1 create`, put its id in `wrangler.jsonc`, `wrangler d1 migrations apply
cryptomania-preview --remote`, `wrangler deploy`, then `wrangler secret put` for each of:

| secret | from |
|---|---|
| `RPC_URL`, `WS_URL` | a devnet RPC |
| `ORACLE_SEED` | base64 of the 32-byte seed file: `base64 -w0 seed.bin \| wrangler secret put ORACLE_SEED` |
| `ORACLE_PAYER` | a Solana CLI keypair file that pays answer fees: `wrangler secret put ORACLE_PAYER < payer.json` |
| `DEMO_PAYER` | a separate keypair file, funded with devnet SOL, for the free roll |

The oracle must already exist (`ts/README.md`); set `ORACLE_ADDRESS` in `wrangler.jsonc`.

To rotate the oracle key, the node needs both seeds during the switch and it takes one today. Add the
second before rotating, or requests on the new key go unanswered.
