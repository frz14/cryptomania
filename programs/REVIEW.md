# Cryptomania on-chain money and trust review

Date: 2026-12-23. Adversarial review of every path where lamports or trust move.

Scope: `programs/cryptomania/src` (lib.rs, state.rs, vrf.rs, error.rs), the example consumer `programs/coinflip/src/lib.rs`, checked against `INTERFACE.md`, `DECISIONS.md` and `vendor/table-vrf` (hash.rs, table.rs, merkle.rs, node.rs, sha256).

No program source and no `e2e.rs` were changed. Nothing was deployed, committed or pushed.

## How to run

```
# once: build the three programs (PATH needs ~/.cargo/bin and ~/solana/v4.3.2/solana-release/bin)
cd programs/cryptomania && cargo build-sbf
cd programs/coinflip && cargo build-sbf
cd programs/tests/evil-callback && cargo build-sbf     # review-only attacker program, never deploy
cd programs/tests && cargo +stable-x86_64-pc-windows-msvc test
```

What ran (2026-12-23): `e2e.rs` 17 passed. `review.rs` 11 tests: the 8 `finding_*` tests fail as intended (each one asserts the safe behaviour), and the 3 `sound_*` tests pass.

New files: `programs/tests/tests/review.rs`, and `programs/tests/evil-callback/` (an attacker callback program used by finding 1).

## Findings

| # | Severity | Finding | Test |
|---|---|---|---|
| 1 | Critical | Any callback program can forward the identity signer and feed forged randomness to any consumer | `finding_1_identity_signer_is_forwarded_and_coinflip_takes_forged_randomness` |
| 2 | High | Request has no fee bound: the authority can raise the fee under a request in flight and take the requester's balance | `finding_2_authority_raises_the_fee_under_a_request_in_flight` |
| 3 | High | The authority picks a request's output by landing its own requests first (slot padding) | `finding_3_authority_picks_output_by_padding_slots` |
| 4 | Medium | RotateKey accepts an already-used key; opened slots are reused, so anyone can predict and grind outputs | `finding_4_rotating_to_an_opened_key_makes_outputs_predictable` |
| 5 | Medium | Pre-funding a PDA blocks InitOracle forever, and blocks any request seed | `finding_5a_prefunded_oracle_pda_blocks_init_forever`, `finding_5b_prefunded_request_pda_blocks_the_request` |
| 6 | Medium (example consumer) | Coinflip lets the player choose the oracle, so a player who runs one wins every flip | `finding_6_coinflip_player_with_own_oracle_wins_every_flip` |
| 7 | Low (example consumer) | A withheld coinflip request can never be cancelled: fee and rent stuck, penalty never paid | `finding_7_withheld_coinflip_request_cannot_be_cancelled` |

### 1. Critical: the identity signer is forwardable, so consumers accept forged randomness

Where: `lib.rs:442-446` (one identity PDA, seeds `["identity"]`, for every request), `lib.rs:467` and `lib.rs:487-489` (the callback CPI signs with it), `INTERFACE.md` "Callback CPI" (the documented consumer checks), `coinflip/src/lib.rs:118-129` (coinflip makes exactly those checks).

Signer privilege carries into nested CPIs. Anyone can make a request whose callback program is their own program. When Cryptomania runs that callback, the attacker's program holds the identity signer and can call any other consumer with it, with any instruction data. The two checks INTERFACE tells consumers to make both pass: the identity is a signer at the right address, and the "requester" field in the data is whatever the attacker writes.

Scenario (as in the test, attacker = a coinflip player):
1. The player picks a flip seed `s` and computes its future flip address `F = pda(["flip", player, s], coinflip)`.
2. The player makes their own Cryptomania request with callback program = attacker program and callback accounts `[coinflip program (ro), F (w)]`.
3. The oracle fulfils that request honestly. If anyone runs its callback early, the attacker program fails on purpose (F does not exist yet), so the callback stays armed (`callback_state = 1`).
4. In one transaction the player sends coinflip `Flip(s, guess)` and then Cryptomania `Callback` for the armed request. The attacker program calls coinflip `Settle` with the identity signer and data = coinflip's requester PDA, F's request address, randomness whose low bit equals the guess.

End state: the flip is settled as won with the forged randomness while its real request is still pending. In the test, 4 of 4 flips were won this way. In any consumer that pays out, this drains the house; it can also force other players' flips to lose if their flip address is known in advance.

Fix (smallest): make the signer speak for one requester. Derive the identity per requester, seeds `["identity", requester]`, sign the callback with that, and have consumers check `identity == findPda(["identity", <own requester PDA>], CRYPTOMANIA_ID)`. A forwarded signer then only speaks for the attacker's own requester. Per-request seeds (`["identity", request]`) are tighter still. Independently of the program fix, document the safe consumer pattern: read the randomness from the request account (owner = Cryptomania, discriminator, status fulfilled, requester = own PDA, address = the request the consumer stored), never from instruction data. Update coinflip and INTERFACE.md to match.

### 2. High: a request has no bound on the fee, penalty or timeout

Where: `lib.rs:315` (Request takes `o.fee`, `o.penalty`, `o.timeout` as they are when it executes), `lib.rs:346-353` (CreateAccount pulls `rent + fee` from the requester), `lib.rs:224-237` (SetTerms takes effect at once), `coinflip/src/lib.rs:70-76` (coinflip forwards the same unbounded fee from the player).

Scenario:
1. The client reads fee = 0.001 SOL and sends its request.
2. The authority's SetTerms(fee = 9 SOL, penalty = 0, timeout = 10,000,000) lands first: same slot, a bundle, or simply between the client's read and its send.
3. The request executes and moves `rent + 9 SOL` from the requester into the request account. The requester signed, so nothing stops it while the balance covers it.
4. Anyone fulfils; the 9 SOL goes to the oracle PDA as free stake; the authority withdraws it.

End state (test): the requester spent 9,001,941,400 lamports for a request quoted at 1,000,000; the authority withdrew 9,000,000,000. The request was also made with zero penalty and a 46-day timeout the requester never agreed to. Each coinflip player is exposed the same way.

Fix: add `max_fee` (and `min_penalty`, `max_timeout`) to the Request data and refuse with BadTerms when the oracle's current terms are worse. Coinflip should take the player's limits and pass them through.

### 3. High: the authority chooses a request's output by padding the slot counter

Where: `lib.rs:311` and `lib.rs:331` (the slot is `next_slot` at execution time), `lib.rs:421-427` and `vrf.rs:175` (the output depends only on key, slot and request address).

The authority holds the seed, so it knows every slot's output on every message, including requests that do not exist yet. A request's address (oracle, requester, seed) is known as soon as its transaction is seen, or earlier when a consumer's seed is predictable (a round number, a counter). The slot is assigned only when the request lands, and anyone can move `next_slot` forward by making requests.

Scenario:
1. The authority learns a victim's request address R.
2. It computes `output(k, message(R))` for `k = next_slot, next_slot+1, ...` and picks the first `k` it likes.
3. It lands `k - next_slot` requests of its own just before R. Their fees go to its own oracle, and their rent comes back on Close.
4. R gets slot `k`; the oracle fulfils honestly; the proof verifies.

End state (test): the authority set the low bit of all 8 victims' randomness (padding per victim `[0, 0, 4, 0, 0, 1, 0, 0]`). Its only cost was transaction fees, 15,000 lamports per padding request including fulfil and close. This contradicts INTERFACE "The oracle cannot choose outputs", and the 150-slot rotation delay does not touch it. The same move also works by re-rotating just before an activation to keep or switch the key (a 1-bit choice), and a player colluding with the authority can be told which seed wins.

Fix: make the output depend on something nobody knows when the slot is fixed. For example, add the SlotHashes entry of the request's own slot (`requested_at`) to the VRF message, read in Fulfill from the SlotHashes sysvar (Fulfill must then land within 512 slots, otherwise the request can only be cancelled, which the penalty already covers). This also defeats the colluding-player seed grind. The remaining risk is an authority that is also the leader of the request's slot. A cheaper partial step is an `expected_slot` field in Request that refuses on mismatch. On its own, that turns choosing into free selective aborting, so it is not enough.

### 4. Medium: RotateKey accepts an already-used key, so opened slots are reused

Where: `lib.rs:205-220` (no check on the new key), `lib.rs:110-121` (activation resets `next_slot` to 0).

Scenario:
1. Slot 0 of the current key serves a request and is fulfilled. Its secret is now public in the Fulfill transaction.
2. The authority rotates to the same key: a restored backup, a config slip, or on purpose. 150 slots later `next_slot` is 0 again.
3. A player with no secret takes the public proof of slot 0, computes the output for candidate seeds, picks a winning seed and requests with it. The oracle's honest fulfilment produces exactly the predicted output.

End state (test): rotation accepted; the new request got slot 0; its randomness equalled the third party's prediction byte for byte. Every consumer of that oracle can be ground by anyone. DECISIONS.md says "a slot can never be reused", but the program allows it.

Fix: refuse a rotation whose (salt, root) equals the current or pending key. The program cannot detect reuse of an older seed under a new salt, because secrets are `H(2, seed, slot)` and do not depend on the salt. So also: the oracle software must generate a fresh seed per key and refuse to load any key it has seen, and INTERFACE should say that reusing a seed makes every opened slot public. Finding 3's fix (slot hash in the message) removes the seed grind, because nobody knows the output before the request lands. A reused slot's output still becomes public as soon as the request lands, before Fulfill.

### 5. Medium: pre-funding a PDA blocks its creation

Where: `lib.rs:178-185` (InitOracle) and `lib.rs:346-353` (Request) use a bare system CreateAccount, which fails with "already in use" when the address holds any lamports.

Scenarios:
- (a) Anyone sends the rent minimum for an empty account (under 0.001 SOL) to `["oracle", authority]` before InitOracle. That authority can never create its oracle (there is one per authority), and the lamports are stranded: only Cryptomania can sign for the PDA, and it does so only in CreateAccount. INTERFACE invites stakers to fund the oracle PDA "with a plain system transfer", so a staker who funds before init does this by accident and loses the stake.
- (b) The same against a request PDA blocks that `(oracle, requester, seed)` for good. A consumer whose seed comes from public state (round number) can never draw that round. Coinflip's whole Flip fails. Coinflip's request seeds are not scoped per player (the requester is the shared PDA), so anyone can also squat a seed a player is about to use.

End state (tests): InitOracle and Request both fail with system error 0 ("account already in use").

Fix: "create or adopt". If the PDA already has lamports, transfer only the shortfall to reach rent (plus the fee for a request), then Allocate and Assign, signing with the PDA seeds. Pre-funded lamports become stake (oracle) or go back to the requester on Close (request).

### 6. Medium (example consumer): coinflip lets the player choose the oracle

Where: `coinflip/src/lib.rs:43` and `59-61`. The oracle is any account owned by Cryptomania.

Scenario: the player creates their own oracle (fee 0, penalty 0) with a key they hold. For each flip they grind the seed until their oracle's output at its next slot matches the guess, then flip through coinflip with that oracle, fulfil and run the callback.

End state (test): 6 of 6 flips won. Coinflip moves no money, but it is the template consumers will copy.

Fix: pin the oracle (a constant, or a config account set by the consumer's admin) and refuse any other. Even a pinned oracle's authority can bias outputs (finding 3) and can tell a colluding player which seed wins, so the oracle must be run by a party independent of the players and the house, or finding 3 must be fixed.

### 7. Low (example consumer): a withheld coinflip request can never be cancelled

Where: `lib.rs:502-511` (Cancel and Close need the requester's signature), coinflip (no Cancel or Close instruction; the requester is coinflip's PDA).

Scenario: the player flips; the oracle never fulfils; the deadline passes. The player cannot sign as coinflip's requester PDA, and coinflip offers no path.

End state (test): after the deadline the request still holds rent + fee (2,936,400 lamports), the oracle keeps 5,000,000 locked forever, and the flip stays unsettled. The penalty meant to deter withholding never reaches anyone. Even after a normal settle, the request rent and the flip rent are never returned (no Close).

Fix: coinflip needs a Cancel path (after the deadline, signs as its requester PDA, forwards fee + penalty to the player, marks the flip void) and a Close path for the request and flip once settled. When it forwards to the player, note that a 0-lamport PDA receiving less than the rent minimum fails the transaction.

## Notes and suspected issues (no failing test)

- **Withholding is a free option above the penalty.** The oracle knows each output when it sees the request, so it withholds whenever the outcome is worth more to it than penalty + fee. A consumer that re-requests after a cancel gives the oracle a re-roll at the penalty's price. Tell consumers to cap the value at risk per request below the penalty and to treat a cancel as a void, not a re-roll.
- **Suspected: the requester gets a free option after the deadline.** After the deadline both Fulfill and Cancel are allowed. If the requester sees the opening before Fulfill lands (a failed Fulfill transaction on chain, a fulfil bundled with a callback the requester controls and makes fail on chain, an exposed mempool or a forked block), they cancel bad outcomes and collect fee + penalty. The oracle node should never bundle Fulfill with a callback, and should not broadcast a proof once a request is past its deadline unless it can land with certainty. No oracle node code is in `ts/src` to check this.
- **Suspected: write-lock griefing of the oracle account.** Every Fulfill and Request write-locks the oracle PDA. An attacker who fills that account's per-block write-lock compute budget with heavy transactions could keep Fulfills out until a deadline passes, then cancel for the penalty. The oracle can outbid with priority fees cheaply (Fulfill is about 30k CU), so this is probably uneconomic. Not tested (LiteSVM does not model block limits).
- **Fork exposure (SDK):** `findRequests` acts on `confirmed`. If a confirmed block were rolled back, a slot whose secret was already published could be handed to a different request. `finalized` removes this at the cost of about 13 seconds.
- **Upgrade authority:** whoever holds the program's upgrade authority can replace the program and take every oracle stake and escrowed fee. The trust model should say so, or the program should be made immutable before mainnet.
- **Third-party "stake"** sent to an oracle PDA belongs to the authority, which can withdraw anything above rent + locked at any time. Stakers have no claim.
- **Lamports sent to the identity PDA are stuck.** It is system-owned and only ever passed read-only, so nothing can move them. This is harmless.
- **Transaction size:** Fulfill (657 bytes of data) plus a callback with 9 or 10 accounts does not fit one legacy transaction (about 1,276 bytes against the 1,232 limit). Send them separately or use a lookup table. Callback alone always fits.
- **Spam:** anyone can consume key slots or lock stake by making requests. Each costs the fee (paid to the oracle), temporary rent and a transaction fee. With fee = 0, exhausting a key costs about 5 SOL in transaction fees, and the authority recovers by rotating (150 slots).

## Checked and found sound

Lamport paths, traced hop by hop. End states:
- Request: requester pays `rent(624) + fee` into the new request PDA. The oracle's `locked += penalty` and `pending_count += 1` happen only after the stake check `lamports >= rent(224) + locked + penalty`. Any failure reverts the whole transaction.
- Fulfill: status must be pending; the proof is verified; status becomes fulfilled before the fee moves; the fee moves request to oracle; `locked -= own penalty`, `pending_count -= 1`. Request keeps exactly rent.
- Cancel: requester signature, same requester, same oracle, pending, `now > deadline`; status becomes cancelled; fee moves request to requester; penalty moves oracle to requester; `locked` and `pending_count` drop by its own values. Request keeps rent.
- Close: requester signature, not pending; all lamports go to the requester; `close()` zeroes owner, lamports and length (solana-account-view 2.1.0), so a same-transaction revival yields an empty system account, not a live request.
- Withdraw: authority signature and match; floor = `rent(224) + locked`, checked with overflow-safe arithmetic.
- Invariant `oracle lamports >= rent + locked` holds across every instruction: only Withdraw (floored) and Cancel (lamports and locked drop by the same penalty) lower it. `locked` always equals the sum of pending requests' stored penalties, and `pending_count` their number, because each request moves pending to fulfilled or cancelled exactly once and carries its own penalty. Neither can underflow.
- State machine: double fulfil, double cancel, fulfil after cancel, cancel after fulfil, callback before fulfil or after cancel, double callback, close while pending, and close twice are all refused (e2e tests plus reading).
- Account confusion: every view checks owner = Cryptomania, exact length (224 vs 624) and discriminator, so a Request cannot pass as an Oracle or the reverse. Fulfill and Cancel bind the request to its stored oracle. Request and InitOracle re-derive their PDAs.
- Duplicate accounts and the `view` reborrow: oracle == request fails on length before a second reference exists; recipient == oracle in Withdraw nets to zero; signer roles cannot be PDAs. Test `sound_duplicate_accounts_do_not_move_value` covers this, including that re-creating a closed request PDA with the same seed gets a fresh slot.
- Callback: re-entry into Cryptomania is blocked by the runtime (A, then B, then A is not allowed) and by the `cb_program != ID` check; the all-zero (system program) callback is refused; CPI metas never grant signer to listed accounts; the identity is read-only, so it cannot be debited, allocated or assigned even when forwarded; `callback_state` is set to done before the CPI and a failing callback reverts everything. Test `sound_callback_refuses_system_program_and_failed_callback_moves_nothing` covers this.
- VRF verifier against the crate: same domain labels (1 to 6), big-endian 4-byte integers, 8-byte big-endian message length, salt then root in the output, `be32(1)` step, leaf at index `slot`, sibling order and the even/odd rule of `Path::climb`, slot bound `< 2^20`, proof length exactly 656. The crate's word-based SHA-256 equals byte SHA-256 (big-endian words, byte-exact `finish_with`). Test `sound_top_slot_matches_crate_and_exhaustion_is_refused` shows slot 2^20 - 1 (odd at all 20 levels) matching the crate's `evaluate`, and the next request refused with KeyExhausted.
- Rotation delay: a pending key becomes current only at `now >= activation`, and pending requests keep the key they were made under (e2e).
- Arithmetic: every lamport and counter update is checked, and `overflow-checks = true` covers `key_count + 1`.

## Not checked

- The TypeScript SDK beyond the request, fulfil and callback builders and `findRequests`. There is no oracle node or CLI in `ts/src`, despite the README listing them, so its batching, retries and key handling were not reviewed.
- The site and its in-browser verifier.
- The Lean proofs, and whether the crate's guarantees hold for the program's use (only the encoding was compared).
- Behaviour on a real validator: compute and write-lock limits, the CPI depth limit in force on mainnet, and real rent values (LiteSVM's rent minimum for an empty account was 329,600 lamports, while mainnet's is 890,880).
- Whether the devnet deployment matches this source, and who holds its upgrade authority.
- Upstream (`upstream/`) and the vendored crate's internals beyond the hash, table, merkle, node and sha256 modules.

## v2 re-review (2026-12-23)

Scope: `git diff 3bf729d da7e281 -- programs` (Cryptomania v2, the new `cryptomania-sdk`, coinflip with Refund and Close), read against the v2 `INTERFACE.md`. No program source was changed.

What ran: `sh programs/run-suite.sh`. SDK unit tests 2 passed. `e2e.rs` 27 passed. New `tests/review_v2.rs` 9 tests: the 3 `finding_v2_*` tests fail as intended (each asserts the safe behaviour) and the 6 `sound_v2_*` tests pass. Note: run-suite now exits non-zero until the three findings are fixed; `cargo test --test e2e` runs the main suite alone.

Verdict: the seven v1 fixes hold. Nothing found loses or double-pays money. Three low findings, two of them in the example consumer and one reachable only through an in-place upgrade of a v1 oracle.

| # | Severity | Finding | Test |
|---|---|---|---|
| v2-1 | Low (example consumer) | Coinflip's flip PDA still uses a bare CreateAccount: pre-funding it blocks that flip for good | `finding_v2_1_prefunded_flip_pda_blocks_that_flip` |
| v2-2 | Low (example consumer) | Changing coinflip's pinned oracle strands every flip still pending on the old one | `finding_v2_2_repinning_the_oracle_strands_pending_flips` |
| v2-3 | Low (upgrade path) | Request does not re-check the oracle's stored timeout; a v1 oracle's timeout makes requests unfulfillable and uncancellable for weeks | `finding_v2_3_a_v1_timeout_makes_a_request_unfulfillable_and_uncancellable` |

### v2-1. Low (example consumer): a pre-funded flip PDA blocks that flip

Where: `coinflip/src/lib.rs:90-91` (`CreateAccount` for `["flip", player, seed]`). The v1 finding 5 fix (create or adopt) went into Cryptomania only.

Scenario: anyone sends the rent minimum for an empty account (890,880 lamports on mainnet) to a player's flip PDA before the player's Flip lands. Every Flip with that seed then fails with system error 0 ("already in use"). Only coinflip can sign for the PDA and it does so only inside CreateAccount, so the lamports are stranded too.

End state (test): Flip fails, `Create Account: account … already in use`. The player loses nothing but can never use that seed. Coinflip's seeds are player-chosen, so a griefer must know or front-run the seed. The real risk is the template: a consumer that copies it with a public seed (round number, counter) loses that round for good.

Fix: create the flip account with the same create-or-adopt step Cryptomania uses (or move `create_pda` into the SDK and use it in both).

### v2-2. Low (example consumer): re-pinning the oracle strands pending flips

Where: `coinflip/src/lib.rs:161` (`finish` requires `oracle == ORACLE`). Cryptomania's Cancel already checks `q.oracle == oracle` (`lib.rs:544`), so the pin check in `finish` adds nothing for safety.

Scenario: flips are pending on oracle A. The owner switches oracles the documented way: rebuild with `COINFLIP_ORACLE = B` and upgrade. A pending flip's deadline passes. Refund with oracle A is refused by coinflip (pin is B); Refund with B is refused by Cryptomania (6000, the request belongs to A). Close needs a settled flip, which needs A to fulfil.

End state (test): both refunds fail; the request keeps 3,018,800 lamports (rent + fee) and the flip 618,000 (rent), status pending, and the oracle's penalty is never paid. Recoverable only by upgrading back to pin A.

Fix: in `finish`, drop the `oracle == ORACLE` check (keep it in `flip`). Cryptomania's Cancel binds the request to its own oracle, and Close does not use the oracle at all. Optionally take the oracle only on the Refund path, so Close does not write-lock the oracle PDA that Fulfill needs.

### v2-3. Low (upgrade path only): Request trusts the stored timeout

Where: `lib.rs:334-339` (Request reads `o.timeout` and only compares it with the requester's `max_timeout`). `check_terms` runs only in InitOracle (`lib.rs:186`) and SetTerms (`lib.rs:249`).

v2 keeps the program id and the 224-byte oracle layout of v1, where the timeout could be up to 10,000,000 slots. An oracle created under v1 keeps that timeout after an in-place upgrade, and v2 accepts it.

Scenario: the oracle's stored timeout is 10,000,000 (v1). A client reads the terms and passes them as its bounds, as INTERFACE tells it to. The request lands. Its slot hash leaves SlotHashes after 512 slots; its deadline is 10,000,000 slots out.

End state (test): 600 slots later Fulfill fails with 6016 and Cancel with 6007. The fee, the request rent and the oracle's locked penalty stay stuck for about 46 days, and the oracle's `locked` stays inflated for that long. Coinflip players are not exposed (coinflip passes `max_timeout = 400`).

Today nothing is exposed: on 2026-12-23 devnet has neither the program `CMAJcfq5…fdtK` nor coinflip's pinned oracle `3EXvrz…BkPp` (getAccountInfo returned null for both). It matters only if a v1 build is deployed and later upgraded in place.

Fix (one line): call `check_terms(timeout)?` on the oracle's stored timeout in Request (or clamp it to `MAX_TIMEOUT_SLOTS`). Upgrading in place with a changed request layout (624 to 656 bytes, new discriminator) also strands every v1 request; deploy v2 fresh or migrate.

### The seven v1 fixes

1. Per-requester identity: sound. A forwarded signer only speaks for the forwarder's own requester. Coinflip's requester only ever signs requests whose callback is coinflip's Settle with that flip as its only account, so nobody else can obtain its identity signer. Checked by `fix_1` (e2e) and `sound_v2_callback_cannot_drive_coinflip_finish`: a callback cannot reach coinflip's Refund, Close or Flip either, because Cryptomania appends 96 bytes and coinflip dispatches finish only on empty data and Flip only on exactly 49 bytes. The request-to-requester read in Callback goes through `view` (owner, length, discriminator), and the identity is re-derived from the stored requester.
2. Bounds: sound. Coinflip hardcodes `max_timeout = 400`, the protocol maximum, so a player cannot tighten it. That is acceptable.
3. Slot hash in the message: sound against the v1 padding attack on a real chain. The slot number is fixed when the request lands, and the bank hash of that slot is unknown until the slot ends. The e2e `fix_3` test cannot show this: LiteSVM's slot hashes are a public hash chain (`create_blockhash(prev)`), so in the harness the next slot hash is predictable. The test only shows the hash is mixed in.
4. Key reuse: sound for the current and pending key, as documented.
5. Adoption: sound in Cryptomania. An account owned by another program or by Cryptomania, a system account with data, and a live oracle are all refused with 6018. Only the shortfall is pulled from the payer. A larger pre-fund stays in the request and goes back to the requester at Close. A pre-funded oracle becomes stake. Not applied to coinflip's flip PDA (v2-1).
6. Pinned oracle: sound for Flip; the extra pin in `finish` causes v2-2.
7. Refund and Close: sound. Every base unit traced (tests `sound_v2_prefunded_coinflip_request_costs_the_player_only_the_fee`, `sound_v2_large_prefund_then_refund_conserves_lamports`, `sound_v2_players_cannot_reach_each_others_lamports`).

### Checked and found sound (v2)

- Coinflip money flow. Flip: player pays flip rent and `rent(656) + fee` into the requester PDA, and Cryptomania pulls exactly that (or only the shortfall of a pre-funded request) in the same instruction. Refund: `gained` = fee + penalty + request lamports, all paid to the player. Close: request rent, then flip rent. The requester PDA ends each instruction where it started. With a pre-funded request, an amount equal to the pre-fund stays in the requester PDA while the same amount reaches the player through the request, so the player still pays exactly the fee. That leftover is stuck (it is the pre-funder's loss), and no instruction can move more than its own `gained` out of the requester PDA, so one player cannot take another's lamports.
- Coinflip state machine: refund twice, refund after fulfil, refund after settle, close before settle, close twice, refund or close with another player's flip or request: all refused (`sound_v2_players_cannot_reach_each_others_lamports`). A fulfilled flip cannot get stuck waiting: its callback is permissionless and Settle cannot fail while the flip exists, and the flip cannot be closed while waiting.
- SlotHashes: pinocchio 0.11.2 `from_account_view` checks the sysvar address; `get_hash` binary-searches the descending entries. Window: the hash of slot N is in SlotHashes from N+1 through at least N+512 (512 entries, one per produced block), and with `timeout ≤ 400` Cancel opens at N+401. No slot exists where a request made under v2 terms can be neither fulfilled nor cancelled (`sound_v2_fulfil_and_cancel_windows_overlap_at_the_max_timeout`). Neither side can force 6016 for gain: the oracle letting a request expire is the same as withholding (it pays the penalty), and the requester cannot affect SlotHashes. In LiteSVM the window is one slot short (a stale start-up entry), a harness artifact.
- Lamport invariants from v1 still hold: `oracle ≥ rent + locked`; fees of pending requests sit in request accounts, not in withdrawable stake.

### Notes (no failing test)

- **Trust model understates the leader case (suspected).** INTERFACE says a leader who also runs the oracle buys "a fresh roll per slot it leads". It can do more: the leader knows the outputs as soon as it fixes its block, so it can try many endings of its own slot (a filler transaction, re-running only the last tick of PoH) and publish the one whose bank hash gives the output it wants. That is many rolls within one slot. Say "a leader colluding with the oracle can choose among many outputs for requests in its slot". Not testable in LiteSVM.
- **`check_callback` is only as safe as the requester.** It holds only if every request the requester signs names the consumer's own callback. If the requester is a user's wallet, or a PDA that some instruction signs with a user-chosen callback (a router), that party can register a callback to its own program and forward the identity signer with forged data. INTERFACE and the SDK header say "your requester PDA" but not why. Add one sentence.
- **Correction to the v1 sound list:** the identity is not always read-only in the callee. A requester can list its own identity PDA as a writable callback account; the CPI merges the duplicate into writable and signer, so its own callback can move lamports out of it or Assign it. This affects only that requester's own identity and does not change `check_callback`'s result. Harmless.
- **Requester free option after the deadline (from v1, unchanged).** INTERFACE now tells the oracle node not to bundle Fulfill with Callback. It should also say not to broadcast a proof for a request past its deadline unless it can land. There is still no oracle node code to check.
- **Stale comment:** `coinflip/src/lib.rs:29` calls `3EXvrz…BkPp` "the devnet oracle", but that account does not exist on devnet.

### Not checked (v2)

- The TypeScript SDK and site (`ts/` and `site/` are untracked, outside the diff), and whether they build v2 Request data (bounds) and pass SlotHashes to Fulfill.
- Real-validator behaviour: SlotHashes with skipped slots, per-account write-lock limits on the oracle and the shared requester PDA, and bank-hash grinding by a leader.
- An in-place v1-to-v2 upgrade with a real v1 build (v2-3 sets a v1 timeout on the oracle account instead).
