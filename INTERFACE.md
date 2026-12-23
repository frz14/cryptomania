# Cryptomania program interface (v2)

v2 (2026-12-23) fixes the seven findings of the money review in `programs/REVIEW.md`: per-requester identity, requester bounds on the terms, the slot hash in the VRF message, key reuse refused, pre-funded PDAs adopted, and the example coin flip pins its oracle and can refund.

Program id (devnet build): `CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK`. Source: `programs/cryptomania/src`.

Post-quantum verifiable randomness. An **oracle** commits to a *Merkle table* of 2^20 secrets with a 48-byte public key (salt 16 + root 32). Each **request** gets the next unused VRF slot of the oracle's current key. Anyone with the slot's 656-byte opening can fulfil the request. The program checks the opening with SHA-256 only and writes the VRF output as the request's randomness. The VRF is the `table` scheme of anthropics/crypto-notes note 000013 (`vendor/table-vrf`).

## Hash encoding (must match byte for byte)

H = SHA-256. `be32` is a 4-byte big-endian integer and `be64` is an 8-byte one.

```
salt          = first 16 bytes of H(be32(1) || seed32)                # owner side only
secret(slot)  = first 16 bytes of H(be32(2) || seed32 || be32(slot))  # owner side only
leaf(slot)    = H(be32(4) || salt16 || be32(slot) || secret16)
parent(l, r)  = H(be32(5) || l32 || r32)
root          = Merkle root over leaves 0..2^20-1 (leaf i at index i; pairs (2k, 2k+1))
output        = H(be32(6) || salt16 || root32 || be32(slot) || be32(1) || secret16 || be64(len(msg)) || msg)
```

Proof (656 B) = `secret16 || sibling[0..20]` with sibling 0 next to the leaf. To climb: at each level, if `index` is even then `node = parent(node, sib)`, else `node = parent(sib, node)`; then `index /= 2`.

**Message** of a request (121 B) = `"cryptomania/v2/randomness"` (25 ASCII bytes) `|| program id (32) || request address (32) || slot hash (32)`. The slot hash is the hash of the slot the request landed in (`requested_at`), read from the SlotHashes sysvar by Fulfill and stored in the request at offset 624.

**Randomness** = `output(slot, message)`, 32 bytes.

Check the owner side against `vendor/table-vrf` and its vectors in `vendor/table-vrf/tests/data/trees.txt`. The seed is 32 random bytes and must serve only one key.

## PDAs

- Oracle: `["oracle", authority]`. There is one oracle per authority.
- Request: `["request", oracle, requester, seed32]`.
- Identity (callback signer): `["identity", requester]`. One per requester, so a callback program cannot forward it to fool another consumer.

## Accounts (little-endian integers, no padding between fields)

Oracle, 224 B, discriminator `"CMORACLE"`:

| off | field | type |
|---|---|---|
| 0 | disc | [8] |
| 8 | authority | [32] |
| 40 | salt | [16] |
| 56 | root | [32] |
| 88 | next_slot | u32 |
| 92 | key_count | u32 |
| 96 | pending_salt | [16] |
| 112 | pending_root | [32] |
| 144 | pending_activation (slot, 0 = none) | u64 |
| 152 | fee (lamports) | u64 |
| 160 | penalty (lamports) | u64 |
| 168 | timeout (slots) | u64 |
| 176 | locked | u64 |
| 184 | pending_count | u64 |
| 192 | total_requests | u64 |
| 200 | total_fulfilled | u64 |
| 208 | total_cancelled | u64 |
| 216 | bump | u8 |

Request, 656 B, discriminator `"CMREQST2"`:

| off | field | type |
|---|---|---|
| 0 | disc | [8] |
| 8 | oracle | [32] |
| 40 | requester | [32] |
| 72 | seed | [32] |
| 104 | salt | [16] |
| 120 | root | [32] |
| 152 | vrf_slot | u32 |
| 156 | status (0 pending, 1 fulfilled, 2 cancelled) | u8 |
| 157 | callback_state (0 none, 1 waiting, 2 done) | u8 |
| 158 | callback_accounts_len | u8 |
| 159 | callback_data_len | u8 |
| 160 | requested_at (slot) | u64 |
| 168 | fee | u64 |
| 176 | penalty | u64 |
| 184 | deadline (slot) | u64 |
| 192 | randomness | [32] |
| 224 | callback_program | [32] |
| 256 | callback_data | [32] |
| 288 | callback_accounts: 10 × (address 32, writable u8) | [330] |
| 618 | bump | u8 |
| 624 | slot_hash (set by Fulfill) | [32] |

To find pending requests for an oracle, call `getProgramAccounts` with dataSize 656, memcmp at offset 8 equal to the oracle address, and memcmp at offset 156 equal to 0.

## Instructions (first data byte = discriminator)

| # | name | accounts | data after the discriminator |
|---|---|---|---|
| 0 | InitOracle | authority (s,w), oracle (w), system | salt16, root32, fee u64, penalty u64, timeout u64 |
| 1 | RotateKey | authority (s), oracle (w) | salt16, root32. The key becomes current 150 slots later. Refused (6017) if it equals the current or pending key. |
| 2 | SetTerms | authority (s), oracle (w) | fee, penalty, timeout. Affects new requests only. |
| 3 | Withdraw | authority (s), oracle (w), recipient (w) | amount u64. The oracle must keep rent + locked. |
| 4 | Request | requester (s,w), oracle (w), request (w), system | seed32, max_fee u64, min_penalty u64, max_timeout u64, has_cb u8; if 1: program32, len u8 (≤32), data, n u8 (≤10), n × (addr32, writable u8) |
| 5 | Fulfill | oracle (w), request (w), SlotHashes sysvar | proof (656 B). Permissionless. Works from the slot after the request until its slot hash leaves SlotHashes (512 slots). |
| 6 | Callback | request (w), callback program, identity, then the n callback accounts in order | none. Permissionless, runs once after Fulfill. |
| 7 | Cancel | requester (s,w), oracle (w), request (w) | none. Only after the deadline while still pending: refunds the fee and pays the penalty from the oracle. |
| 8 | Close | requester (s,w), request (w) | none. Only when not pending: returns the rent. |

The timeout must be between 50 and 400 slots, so a request can always be fulfilled or cancelled while its slot hash is still in SlotHashes.

**Bounds.** The requester names the worst terms it accepts. Request fails with 6015 if the oracle's fee is above `max_fee`, its penalty below `min_penalty` or its timeout above `max_timeout`. Clients read the oracle's terms just before sending and pass them as the bounds.

**Pre-funded addresses.** If someone sends lamports to an oracle or request PDA before it exists, InitOracle and Request adopt it (top up, allocate, assign) instead of failing. An address that already holds data is refused (6018).

**Oracle node.** Send Fulfill in its own transaction and the Callback in a later one. Never bundle them: a bundled transaction that fails on the callback would publish the proof without landing it, and after the deadline the requester could cancel instead. Retry Fulfill on 6016 from the next slot.

**Stake.** Anyone can fund an oracle with a plain system transfer to its PDA. A request is refused unless the oracle's lamports cover `rent + locked + penalty`. Every pending request's penalty is locked until it is fulfilled or cancelled.

**Callback CPI.** The instruction data is `callback_data || requester32 || request32 || randomness32`. Accounts are the identity PDA (signer, readonly) followed by the listed accounts with their writable flags. A consumer must check that the first account signed and is `findPda(["identity", my_requester], CRYPTOMANIA_ID)`, where `my_requester` is its own requester PDA, and that the requester in the data is that PDA. `cryptomania_sdk::check_callback` does both. The requester must be the consumer's own PDA, used only for requests whose callback is that consumer. A user wallet or a shared router as the requester would let anyone's request carry the consumer's identity.

## Errors

Custom codes: 6000 WrongAccount, 6001 NotAuthority, 6002 BadTerms, 6003 KeyExhausted, 6004 InsufficientStake, 6005 NotPending, 6006 InvalidProof, 6007 TooEarly, 6008 StillPending, 6009 NoCallback, 6010 CallbackMismatch, 6011 BadCallback, 6012 NotRequester, 6013 BelowLocked, 6014 WrongPda, 6015 TermsChanged, 6016 SlotHashUnavailable, 6017 KeyReused, 6018 AccountInUse.

## Trust model (state it honestly everywhere)

- **Nobody can predict an output before its request lands.** The output mixes the oracle's committed secret with the hash of the slot the request landed in. In v1 the oracle knew every output in advance and could pad the slot counter to pick one; the slot hash closes that.
- **One weakness left: slot leaders.** The validator that produces the request's slot sees its slot hash first, and can change it by changing what goes into its block. A leader working with the oracle could therefore try many versions of its slot, or push the request into a later slot, and pick the output it likes. Keep the value at risk per request small, and run oracles apart from validators.
- **The oracle can withhold.** It knows a request's output once the request's slot is done. If it never fulfils, the requester cancels after the timeout and gets the fee back plus the penalty from the oracle's stake.
- **Post-quantum.** Security rests only on SHA-256 behaving like a random oracle, including against quantum attackers. This is proved in Lean in note 000013. It has no curve, lattice or trusted setup.
- **Keys must never repeat.** Opened slots of a key are public. The program refuses the current and pending key; the oracle node must generate a fresh seed for every key.
- **Upgrade authority.** Whoever holds the program's upgrade authority can replace it and take every stake and escrowed fee. Make the program immutable before mainnet.
- **What is not proved.** The Lean proofs cover Anthropic's Rust crate, not our on-chain re-implementation. Our verifier is tested against their crate's outputs.
