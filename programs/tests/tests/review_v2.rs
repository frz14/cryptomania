//! v2 re-review (programs/REVIEW.md, "v2 re-review (2026-12-23)"). Helpers copied from e2e.rs.
//! Build first with `sh programs/run-suite.sh`.
//!
//! `finding_v2_*` tests assert the safe behaviour, so they FAIL on da7e281 until fixed.
//! `sound_v2_*` tests pass: they pin down behaviour the review checked and found correct.
use litesvm::LiteSVM;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::{read_keypair_file, Keypair};
use solana_signer::Signer;
use solana_transaction::Transaction;
use table_vrf::table::SecretKey;
use table_vrf::{Seed, Slot};

const REQUEST_LEN: usize = 656;
const FLIP_LEN: usize = 112;
const FEE: u64 = 1_000_000;
const PENALTY: u64 = 5_000_000;
const TIMEOUT: u64 = 100;
const SOL: u64 = 1_000_000_000;
const TX_FEE: u64 = 5_000;

fn id() -> Address { "CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK".parse().unwrap() }
fn flip_id() -> Address { "FPr7VQyBeR9FwbXbZZNJhe9xjvgdLCKazk3oH9JoVBwx".parse().unwrap() }
fn evil_id() -> Address { "Evi1111111111111111111111111111111111111111".parse().unwrap() }
fn sys() -> Address { Address::default() }
fn slot_hashes_id() -> Address { "SysvarS1otHashes111111111111111111111111111".parse().unwrap() }
fn pda(seeds: &[&[u8]], p: &Address) -> Address { Address::find_program_address(seeds, p).0 }
fn file(rel: &str) -> String { format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")) }
fn so(rel: &str) -> Vec<u8> {
    let p = file(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e} (run programs/run-suite.sh first)"))
}
fn w(k: Address) -> AccountMeta { AccountMeta::new(k, false) }
fn r(k: Address) -> AccountMeta { AccountMeta::new_readonly(k, false) }
fn ws(k: Address) -> AccountMeta { AccountMeta::new(k, true) }
fn u64_at(d: &[u8], o: usize) -> u64 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }
fn u32_at(d: &[u8], o: usize) -> u32 { u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) }
fn custom(r: &Res, code: u32) -> bool { matches!(r, Err(e) if e.contains(&format!("Custom({code})"))) }
fn seed(n: u8) -> [u8; 32] { [n; 32] }

fn new_key(byte: u8) -> SecretKey {
    let mut seed = [byte; 32];
    seed[0] = byte.wrapping_mul(31).wrapping_add(7);
    SecretKey::generate(Seed::from_bytes(&seed))
}

type Res = Result<u64, String>;

fn init_ix(authority: &Address, key: &SecretKey, fee: u64, penalty: u64, timeout: u64) -> Instruction {
    let oracle = pda(&[b"oracle", authority.as_ref()], &id());
    let mut d = vec![0u8];
    d.extend_from_slice(&key.public_key().to_bytes());
    for v in [fee, penalty, timeout] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    Instruction { program_id: id(), accounts: vec![ws(*authority), w(oracle), r(sys())], data: d }
}

fn bare_svm() -> LiteSVM {
    let mut svm = LiteSVM::new();
    svm.add_program(id(), &so("../cryptomania/target/deploy/cryptomania.so")).unwrap();
    svm.add_program(flip_id(), &so("fixtures/build/coinflip.so")).unwrap();
    svm.add_program(evil_id(), &so("evil-callback/target/deploy/evil_callback.so")).unwrap();
    svm.warp_to_slot(1_000);
    svm
}

struct Env {
    svm: LiteSVM,
    authority: Keypair,
    oracle: Address,
    key: SecretKey,
}

impl Env {
    fn new(stake: u64) -> Self { Self::build(Keypair::new(), stake, TIMEOUT) }
    fn coinflip_oracle(stake: u64) -> Self {
        Self::build(read_keypair_file(file("fixtures/test-oracle-authority.json")).unwrap(), stake, TIMEOUT)
    }
    fn build(authority: Keypair, stake: u64, timeout: u64) -> Self {
        let mut svm = bare_svm();
        svm.airdrop(&authority.pubkey(), 100 * SOL).unwrap();
        let oracle = pda(&[b"oracle", authority.pubkey().as_ref()], &id());
        let mut env = Env { svm, authority, oracle, key: new_key(1) };
        let a = env.authority.insecure_clone();
        let ix = init_ix(&a.pubkey(), &env.key, FEE, PENALTY, timeout);
        env.send(&[&a], vec![ix]).unwrap();
        if stake > 0 {
            env.transfer(&a, &oracle, stake);
        }
        env
    }
    fn send(&mut self, signers: &[&Keypair], ixs: Vec<Instruction>) -> Res {
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&ixs, Some(&signers[0].pubkey()), signers, self.svm.latest_blockhash());
        match self.svm.send_transaction(tx) {
            Ok(m) => Ok(m.compute_units_consumed),
            Err(e) => Err(format!("{:?} | {}", e.err, e.meta.logs.join(" / "))),
        }
    }
    fn transfer(&mut self, from: &Keypair, to: &Address, lamports: u64) {
        let ix = solana_system_interface::instruction::transfer(&from.pubkey(), to, lamports);
        self.send(&[from], vec![ix]).unwrap();
    }
    fn user(&mut self) -> Keypair {
        let k = Keypair::new();
        self.svm.airdrop(&k.pubkey(), 10 * SOL).unwrap();
        k
    }
    fn terms(&self) -> (u64, u64, u64) { (self.oracle_u64(152), self.oracle_u64(160), self.oracle_u64(168)) }
    fn request_ix(&self, requester: &Address, seed: [u8; 32]) -> (Address, Instruction) {
        let req = pda(&[b"request", self.oracle.as_ref(), requester.as_ref(), &seed], &id());
        let mut d = vec![4u8];
        d.extend_from_slice(&seed);
        let t = self.terms();
        for v in [t.0, t.1, t.2] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d.push(0);
        (req, Instruction { program_id: id(), accounts: vec![ws(*requester), w(self.oracle), w(req), r(sys())], data: d })
    }
    fn request(&mut self, requester: &Keypair, seed: [u8; 32]) -> Result<Address, String> {
        let (req, ix) = self.request_ix(&requester.pubkey(), seed);
        self.send(&[requester], vec![ix]).map(|_| req)
    }
    fn fulfill(&mut self, payer: &Keypair, req: &Address) -> Res {
        if self.now() <= self.requested_at(req) {
            self.warp(1);
        }
        let proof = self.key.prove(Slot::new(self.vrf_slot(req)).unwrap()).to_bytes().to_vec();
        let mut d = vec![5u8];
        d.extend_from_slice(&proof);
        let ix = Instruction { program_id: id(), accounts: vec![w(self.oracle), w(*req), r(slot_hashes_id())], data: d };
        self.send(&[payer], vec![ix])
    }
    fn cancel(&mut self, requester: &Keypair, req: &Address) -> Res {
        let ix = Instruction { program_id: id(), accounts: vec![ws(requester.pubkey()), w(self.oracle), w(*req)], data: vec![7] };
        self.send(&[requester], vec![ix])
    }
    fn data(&self, a: &Address) -> Vec<u8> { self.svm.get_account(a).map(|x| x.data).unwrap_or_default() }
    fn lamports(&self, a: &Address) -> u64 { self.svm.get_account(a).map(|x| x.lamports).unwrap_or(0) }
    fn vrf_slot(&self, req: &Address) -> u32 { u32_at(&self.data(req), 152) }
    fn status(&self, req: &Address) -> u8 { self.data(req).get(156).copied().unwrap_or(u8::MAX) }
    fn requested_at(&self, req: &Address) -> u64 { u64_at(&self.data(req), 160) }
    fn deadline(&self, req: &Address) -> u64 { u64_at(&self.data(req), 184) }
    fn oracle_u64(&self, off: usize) -> u64 { u64_at(&self.data(&self.oracle), off) }
    fn rent(&self, len: usize) -> u64 { self.svm.minimum_balance_for_rent_exemption(len) }
    fn now(&self) -> u64 { self.svm.get_sysvar::<solana_clock::Clock>().slot }
    fn warp(&mut self, by: u64) {
        let now = self.now();
        self.svm.warp_to_slot(now + by);
    }
}

// ── coinflip helpers ──────────────────────────────────────────────────────

fn requester() -> Address { pda(&[b"requester"], &flip_id()) }

fn flip_accounts(e: &Env, player: &Address, s: [u8; 32]) -> (Address, Address) {
    let flip = pda(&[b"flip", player.as_ref(), &s], &flip_id());
    let req = pda(&[b"request", e.oracle.as_ref(), requester().as_ref(), flip.as_ref()], &id());
    (flip, req)
}

fn flip_ix(e: &Env, player: &Address, s: [u8; 32], guess: u8) -> Instruction {
    let (flip, req) = flip_accounts(e, player, s);
    let mut d = vec![0u8];
    d.extend_from_slice(&s);
    d.push(guess);
    d.extend_from_slice(&FEE.to_le_bytes());
    d.extend_from_slice(&PENALTY.to_le_bytes());
    Instruction { program_id: flip_id(), accounts: vec![ws(*player), w(flip), w(requester()), w(e.oracle), w(req), r(sys()), r(id())], data: d }
}

fn start_flip(e: &mut Env, player: &Keypair, s: [u8; 32]) -> (Address, Address) {
    let ix = flip_ix(e, &player.pubkey(), s, 1);
    e.send(&[player], vec![ix]).unwrap();
    flip_accounts(e, &player.pubkey(), s)
}

fn callback_ix(req: Address, flip: Address) -> Instruction {
    let identity = pda(&[b"identity", requester().as_ref()], &id());
    Instruction { program_id: id(), accounts: vec![w(req), r(flip_id()), r(identity), w(flip)], data: vec![6] }
}

fn finish_ix(oracle: Address, player: &Address, flip: Address, req: Address, refund: bool) -> Instruction {
    Instruction {
        program_id: flip_id(),
        accounts: vec![ws(*player), w(flip), w(requester()), w(oracle), w(req), r(id()), r(sys())],
        data: vec![if refund { 2 } else { 3 }],
    }
}

// ═════════════════════════════════════════════════════════════════════════
// Findings (each asserts the safe behaviour, so it fails on da7e281)
// ═════════════════════════════════════════════════════════════════════════

/// v2-1 (Low, example consumer): coinflip still creates the flip PDA with a bare CreateAccount, the
/// pattern v1 finding 5 fixed in Cryptomania. Lamports sent to ["flip", player, seed] first make
/// every Flip with that seed fail, and the lamports are stranded (only coinflip can sign for the PDA,
/// and only inside CreateAccount). A consumer that copies this with a public seed (round number,
/// counter) loses that round for good.
#[test]
fn finding_v2_1_prefunded_flip_pda_blocks_that_flip() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let g = e.user();
    let (flip, _) = flip_accounts(&e, &p.pubkey(), seed(11));
    let dust = e.rent(0);
    e.transfer(&g, &flip, dust);
    let ix = flip_ix(&e, &p.pubkey(), seed(11), 1);
    let res = e.send(&[&p], vec![ix]);
    assert!(res.is_ok(), "a pre-funded flip PDA should be adopted like Cryptomania's PDAs; Flip failed: {res:?}");
}

/// v2-2 (Low, example consumer): `finish` refuses any oracle but the build-time pin, although
/// Cryptomania's Cancel already binds the request to its own oracle. Switching oracles the
/// documented way (rebuild with another COINFLIP_ORACLE and upgrade) leaves every flip still
/// pending on the old oracle with no refund: the new pin refuses the old oracle, and Cryptomania
/// refuses the new one. Fee + request rent + flip rent stay stuck and the penalty is never paid,
/// until the program is upgraded back.
#[test]
fn finding_v2_2_repinning_the_oracle_strands_pending_flips() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let (flip, req) = start_flip(&mut e, &p, seed(12));
    // The default build in coinflip/target/deploy is pinned to the devnet oracle 3EXvrz…BkPp.
    e.svm.add_program(flip_id(), &so("../coinflip/target/deploy/coinflip.so")).unwrap();
    e.warp(TIMEOUT + 1);
    let old_oracle = e.oracle;
    let new_pin: Address = "3EXvrzFVLn3sxAYMYLZUvF3xWfCKGenc36YV4HaBbkPp".parse().unwrap();
    let with_old = e.send(&[&p], vec![finish_ix(old_oracle, &p.pubkey(), flip, req, true)]);
    let with_new = e.send(&[&p], vec![finish_ix(new_pin, &p.pubkey(), flip, req, true)]);
    println!("refund with the request's oracle: {with_old:?}\nrefund with the new pin: {with_new:?}");
    println!("stuck: request {} + flip {} lamports, request status {}", e.lamports(&req), e.lamports(&flip), e.status(&req));
    assert!(with_old.is_ok() || with_new.is_ok(), "a pending flip must stay refundable after the oracle pin changes");
}

/// v2-3 (Low, upgrade path only): Request trusts the oracle's stored timeout and does not re-check
/// it against MAX_TIMEOUT_SLOTS. The oracle layout and program id did not change between v1 and v2,
/// so an oracle made under v1 (timeout up to 10,000,000) keeps its timeout after an in-place
/// upgrade. A client that passes the oracle's live terms as its bounds (as INTERFACE says) gets a
/// request whose slot hash expires (512 slots) long before its deadline: it can be neither
/// fulfilled (6016) nor cancelled (6007) until the deadline, about 46 days later.
#[test]
fn finding_v2_3_a_v1_timeout_makes_a_request_unfulfillable_and_uncancellable() {
    let mut e = Env::new(SOL);
    // The same 224-byte oracle account as v1 made it: only the timeout field differs.
    let mut acct = e.svm.get_account(&e.oracle).unwrap();
    acct.data[168..176].copy_from_slice(&10_000_000u64.to_le_bytes());
    e.svm.set_account(e.oracle, acct).unwrap();
    let u = e.user();
    let made = e.request(&u, seed(1));
    if let Err(err) = &made {
        assert!(err.contains("Custom(6002)"), "refused, but not as BadTerms: {err}");
        return; // the safe behaviour
    }
    let req = made.unwrap();
    println!("deadline {} slots after the request", e.deadline(&req) - e.requested_at(&req));
    e.warp(600);
    let f = e.fulfill(&u, &req);
    let c = e.cancel(&u, &req);
    println!("fulfil: {f:?}\ncancel: {c:?}");
    assert!(f.is_ok() || c.is_ok(), "the request can be neither fulfilled (6016) nor cancelled (6007)");
}

// ═════════════════════════════════════════════════════════════════════════
// Checked and sound
// ═════════════════════════════════════════════════════════════════════════

/// Adoption of a pre-funded coinflip request PDA: the player still pays exactly the fee. The
/// pre-funder's lamports reach the player through the request's rent, and an equal amount of the
/// player's own deposit stays behind in the shared requester PDA, where nobody can move it.
#[test]
fn sound_v2_prefunded_coinflip_request_costs_the_player_only_the_fee() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let g = e.user();
    let (flip, req) = flip_accounts(&e, &p.pubkey(), seed(21));
    let dust = e.rent(0);
    e.transfer(&g, &req, dust);
    let start = e.lamports(&p.pubkey());
    start_flip(&mut e, &p, seed(21));
    assert_eq!(e.lamports(&req), e.rent(REQUEST_LEN) + FEE, "topped up to rent + fee, not more");
    assert_eq!(e.lamports(&requester()), dust, "the requester PDA keeps what it did not have to send");
    e.fulfill(&p, &req).unwrap();
    e.send(&[&p], vec![callback_ix(req, flip)]).unwrap();
    e.send(&[&p], vec![finish_ix(e.oracle, &p.pubkey(), flip, req, false)]).unwrap();
    assert_eq!(start - e.lamports(&p.pubkey()), FEE + 4 * TX_FEE, "flip, fulfil, callback, close");
    assert_eq!(e.lamports(&requester()), dust, "stranded, but it is the pre-funder's loss");
}

/// The same with a donation larger than rent + fee, refunded: every lamport is accounted for.
#[test]
fn sound_v2_large_prefund_then_refund_conserves_lamports() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let g = e.user();
    let (flip, req) = flip_accounts(&e, &p.pubkey(), seed(22));
    let need = e.rent(REQUEST_LEN) + FEE;
    let donation = need + 1_000_000;
    e.transfer(&g, &req, donation);
    let (p0, o0, rq0) = (e.lamports(&p.pubkey()), e.lamports(&e.oracle), e.lamports(&requester()));
    start_flip(&mut e, &p, seed(22));
    assert_eq!(e.lamports(&req), donation, "nothing pulled from the requester");
    e.warp(TIMEOUT + 1);
    e.send(&[&p], vec![finish_ix(e.oracle, &p.pubkey(), flip, req, true)]).unwrap();
    assert_eq!(e.lamports(&req), 0);
    assert_eq!(e.lamports(&flip), 0);
    assert_eq!(e.lamports(&e.oracle), o0 - PENALTY);
    assert_eq!(e.lamports(&requester()) - rq0, need, "the player's unused deposit stays in the requester PDA");
    // Player: -need deposit + donation + penalty, minus two transaction fees.
    assert_eq!(e.lamports(&p.pubkey()) as i128 - p0 as i128, donation as i128 - need as i128 + PENALTY as i128 - 2 * TX_FEE as i128);
}

/// create_pda adopts only empty system accounts: one owned by another program is refused, and so
/// is a re-init of a live oracle.
#[test]
fn sound_v2_create_pda_refuses_foreign_owned_and_live_accounts() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let target = pda(&[b"request", e.oracle.as_ref(), u.pubkey().as_ref(), &seed(5)], &id());
    for owner in [flip_id(), id()] {
        e.svm
            .set_account(target, solana_account::Account { lamports: SOL, data: vec![], owner, executable: false, rent_epoch: 0 })
            .unwrap();
        assert!(custom(&e.request(&u, seed(5)).map(|_| 0), 6018), "owner {owner}");
    }
    let a = e.authority.insecure_clone();
    let again = init_ix(&a.pubkey(), &new_key(9), 0, 0, 100);
    assert!(custom(&e.send(&[&a], vec![again]), 6018), "a live oracle is not re-initialised");
}

/// With the longest timeout (400), the cancel window opens while the request's slot hash is still in
/// SlotHashes, so there is no slot in which a request can be neither fulfilled nor cancelled.
#[test]
fn sound_v2_fulfil_and_cancel_windows_overlap_at_the_max_timeout() {
    let mut e = Env::build(Keypair::new(), SOL, 400);
    let u = e.user();
    let r1 = e.request(&u, seed(1)).unwrap();
    let r2 = e.request(&u, seed(2)).unwrap();
    let r3 = e.request(&u, seed(3)).unwrap();
    assert_eq!(e.requested_at(&r1), e.requested_at(&r3));
    e.warp(400);
    assert!(custom(&e.cancel(&u, &r1), 6007), "deadline slot itself: too early");
    e.warp(1);
    e.cancel(&u, &r1).unwrap();
    e.fulfill(&u, &r2).unwrap();
    // On a validator the hash of slot N stays in SlotHashes through slot N + 512 (more with skipped
    // slots). Here one of the 512 entries is a stale one LiteSVM starts with (slot 479952000, left
    // when bare_svm warps back to 1000), so the harness window ends one slot early, at N + 511.
    e.warp(511 - 401);
    e.fulfill(&u, &r3).unwrap();
    let r4 = e.request(&u, seed(4)).unwrap();
    e.warp(512);
    assert!(custom(&e.fulfill(&u, &r4), 6016), "past the window only cancel is left");
    e.cancel(&u, &r4).unwrap();
}

/// The shared requester PDA: one player cannot refund or close another's flip, a flip is refunded
/// once, a settled flip cannot be refunded, and each refund pays only its own request.
#[test]
fn sound_v2_players_cannot_reach_each_others_lamports() {
    let mut e = Env::coinflip_oracle(SOL);
    let (a, b) = (e.user(), e.user());
    let (fa, ra) = start_flip(&mut e, &a, seed(31));
    let (fb, rb) = start_flip(&mut e, &b, seed(32));
    let (fc, rc) = start_flip(&mut e, &a, seed(33));
    e.warp(TIMEOUT + 1);
    // A pairs their own flip with B's request, or signs for B's flip: refused.
    assert!(e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fa, rb, true)]).is_err());
    assert!(e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fb, rb, true)]).is_err());
    let rb_before = e.lamports(&rb);
    e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fa, ra, true)]).unwrap();
    assert_eq!(e.lamports(&requester()), 0);
    assert_eq!(e.lamports(&rb), rb_before, "B's request untouched");
    assert!(e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fa, ra, true)]).is_err(), "refund twice");
    // A late fulfil settles flip C; it can then be closed, not refunded.
    e.fulfill(&a, &rc).unwrap();
    assert!(e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fc, rc, true)]).is_err(), "refund after fulfil");
    assert!(e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fc, rc, false)]).is_err(), "close before settle");
    e.send(&[&a], vec![callback_ix(rc, fc)]).unwrap();
    assert!(e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fc, rc, true)]).is_err(), "refund after settle");
    e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fc, rc, false)]).unwrap();
    assert!(e.send(&[&a], vec![finish_ix(e.oracle, &a.pubkey(), fc, rc, false)]).is_err(), "close twice");
    // B is still whole and refunds their own.
    let b0 = e.lamports(&b.pubkey());
    e.send(&[&b], vec![finish_ix(e.oracle, &b.pubkey(), fb, rb, true)]).unwrap();
    assert_eq!(e.lamports(&b.pubkey()), b0 + rb_before + PENALTY + e.rent(FLIP_LEN) - TX_FEE);
    assert_eq!(e.lamports(&requester()), 0);
}

/// The callback cannot be aimed at coinflip's Refund/Close or Flip: Cryptomania appends 96 bytes,
/// and coinflip's dispatcher only accepts finish with no data and Flip with exactly 49 bytes.
#[test]
fn sound_v2_callback_cannot_drive_coinflip_finish() {
    let mut e = Env::coinflip_oracle(SOL);
    let attacker = e.user();
    let victim = e.user();
    let (vflip, vreq) = flip_accounts(&e, &victim.pubkey(), seed(41));
    // The attacker's request calls coinflip's Refund (prefix [2]) with the victim's accounts.
    let accts = vec![(vflip, true), (requester(), true), (e.oracle, true), (vreq, true), (id(), false), (sys(), false)];
    let areq = pda(&[b"request", e.oracle.as_ref(), attacker.pubkey().as_ref(), &seed(99)], &id());
    let mut d = vec![4u8];
    d.extend_from_slice(&seed(99));
    for v in [FEE, PENALTY, TIMEOUT] {
        d.extend_from_slice(&v.to_le_bytes());
    }
    d.push(1);
    d.extend_from_slice(flip_id().as_ref());
    d.push(1);
    d.push(2);
    d.push(accts.len() as u8);
    for (a, wr) in &accts {
        d.extend_from_slice(a.as_ref());
        d.push(*wr as u8);
    }
    let ix = Instruction { program_id: id(), accounts: vec![ws(attacker.pubkey()), w(e.oracle), w(areq), r(sys())], data: d };
    e.send(&[&attacker], vec![ix]).unwrap();
    start_flip(&mut e, &victim, seed(41));
    e.fulfill(&attacker, &areq).unwrap();
    e.warp(TIMEOUT + 1);
    let identity = pda(&[b"identity", attacker.pubkey().as_ref()], &id());
    let mut metas = vec![w(areq), r(flip_id()), r(identity)];
    metas.extend(accts.iter().map(|(a, wr)| if *wr { w(*a) } else { r(*a) }));
    let res = e.send(&[&attacker], vec![Instruction { program_id: id(), accounts: metas, data: vec![6] }]);
    assert!(res.is_err());
    assert_eq!(e.status(&vreq), 0, "victim's request still pending");
    assert_eq!(e.data(&vflip)[105], 0, "victim's flip still waiting");
}
