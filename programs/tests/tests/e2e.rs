//! Cryptomania v2 + coinflip in LiteSVM. Keys and proofs come from Anthropic's `table-vrf` crate
//! (vendor/table-vrf), so every pass also checks our on-chain verifier against theirs.
//! Build first with `sh programs/run-suite.sh` (it builds the test copy of coinflip, pinned to the
//! throwaway oracle authority in fixtures/, and the review's attacker program).
//!
//! Tests named `fix_*` are the money review's findings (programs/REVIEW.md), turned around: each
//! failed on v1 and must pass on v2.
use litesvm::LiteSVM;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::{read_keypair_file, Keypair};
use solana_signer::Signer;
use solana_slot_hashes::SlotHashes;
use solana_transaction::Transaction;
use table_vrf::table::{Proof, SecretKey};
use table_vrf::{Seed, Slot};

const ORACLE_LEN: usize = 224;
const REQUEST_LEN: usize = 656;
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
fn rs(k: Address) -> AccountMeta { AccountMeta::new_readonly(k, true) }
fn u64_at(d: &[u8], o: usize) -> u64 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }
fn u32_at(d: &[u8], o: usize) -> u32 { u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) }

fn new_key(byte: u8) -> SecretKey {
    let mut seed = [byte; 32];
    seed[0] = byte.wrapping_mul(31).wrapping_add(7);
    SecretKey::generate(Seed::from_bytes(&seed))
}

fn message(request: &Address, slot_hash: &[u8; 32]) -> Vec<u8> {
    let mut m = b"cryptomania/v2/randomness".to_vec();
    m.extend_from_slice(id().as_ref());
    m.extend_from_slice(request.as_ref());
    m.extend_from_slice(slot_hash);
    m
}

struct Env {
    svm: LiteSVM,
    authority: Keypair,
    oracle: Address,
    key: SecretKey,
    cu: Vec<(String, u64)>,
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

impl Env {
    fn new(stake: u64) -> Self { Self::build(Keypair::new(), stake, FEE, PENALTY, TIMEOUT) }

    /// The oracle that the test build of coinflip is pinned to.
    fn coinflip_oracle(stake: u64) -> Self {
        Self::build(read_keypair_file(file("fixtures/test-oracle-authority.json")).unwrap(), stake, FEE, PENALTY, TIMEOUT)
    }

    fn build(authority: Keypair, stake: u64, fee: u64, penalty: u64, timeout: u64) -> Self {
        let mut svm = bare_svm();
        svm.airdrop(&authority.pubkey(), 100 * SOL).unwrap();
        let oracle = pda(&[b"oracle", authority.pubkey().as_ref()], &id());
        let key = new_key(1);
        let mut env = Env { svm, authority, oracle, key, cu: vec![] };
        let a = env.authority.insecure_clone();
        let ix = init_ix(&a.pubkey(), &env.key, fee, penalty, timeout);
        env.send("init", &[&a], vec![ix]).unwrap();
        if stake > 0 {
            env.transfer(&a, &oracle, stake);
        }
        env
    }

    fn send(&mut self, label: &str, signers: &[&Keypair], ixs: Vec<Instruction>) -> Res {
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&ixs, Some(&signers[0].pubkey()), signers, self.svm.latest_blockhash());
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.cu.push((label.into(), m.compute_units_consumed));
                Ok(m.compute_units_consumed)
            }
            Err(e) => Err(format!("{:?} | {}", e.err, e.meta.logs.join(" / "))),
        }
    }

    fn transfer(&mut self, from: &Keypair, to: &Address, lamports: u64) {
        let ix = solana_system_interface::instruction::transfer(&from.pubkey(), to, lamports);
        self.send("transfer", &[from], vec![ix]).unwrap();
    }

    fn user(&mut self) -> Keypair {
        let k = Keypair::new();
        self.svm.airdrop(&k.pubkey(), 10 * SOL).unwrap();
        k
    }

    fn terms(&self) -> (u64, u64, u64) { (self.oracle_u64(152), self.oracle_u64(160), self.oracle_u64(168)) }

    fn request_ix_with(&self, requester: &Address, seed: [u8; 32], bounds: (u64, u64, u64), callback: Option<(Address, Vec<u8>, Vec<(Address, bool)>)>) -> (Address, Instruction) {
        let req = pda(&[b"request", self.oracle.as_ref(), requester.as_ref(), &seed], &id());
        let mut d = vec![4u8];
        d.extend_from_slice(&seed);
        for v in [bounds.0, bounds.1, bounds.2] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        match callback {
            None => d.push(0),
            Some((prog, data, accts)) => {
                d.push(1);
                d.extend_from_slice(prog.as_ref());
                d.push(data.len() as u8);
                d.extend_from_slice(&data);
                d.push(accts.len() as u8);
                for (a, wr) in accts {
                    d.extend_from_slice(a.as_ref());
                    d.push(wr as u8);
                }
            }
        }
        (req, Instruction { program_id: id(), accounts: vec![ws(*requester), w(self.oracle), w(req), r(sys())], data: d })
    }

    fn request_ix(&self, requester: &Address, seed: [u8; 32], callback: Option<(Address, Vec<u8>, Vec<(Address, bool)>)>) -> (Address, Instruction) {
        self.request_ix_with(requester, seed, self.terms(), callback)
    }

    fn request(&mut self, requester: &Keypair, seed: [u8; 32]) -> Result<Address, String> {
        let (req, ix) = self.request_ix(&requester.pubkey(), seed, None);
        self.send("request", &[requester], vec![ix]).map(|_| req)
    }

    fn fulfill_ix(&self, req: &Address, proof: &[u8]) -> Instruction {
        let mut d = vec![5u8];
        d.extend_from_slice(proof);
        Instruction { program_id: id(), accounts: vec![w(self.oracle), w(*req), r(slot_hashes_id())], data: d }
    }

    /// Fulfils from the next slot, like a real oracle (the request's own slot hash must exist).
    fn fulfill_with(&mut self, payer: &Keypair, req: &Address, proof: &[u8]) -> Res {
        if self.now() <= self.requested_at(req) {
            self.warp(1);
        }
        let ix = self.fulfill_ix(req, proof);
        self.send("fulfill", &[payer], vec![ix])
    }

    fn prove(&self, key: &SecretKey, slot: u32) -> Vec<u8> { key.prove(Slot::new(slot).unwrap()).to_bytes().to_vec() }

    fn fulfill(&mut self, payer: &Keypair, req: &Address) -> Res {
        let proof = self.prove(&self.key, self.vrf_slot(req));
        self.fulfill_with(payer, req, &proof)
    }

    fn data(&self, a: &Address) -> Vec<u8> { self.svm.get_account(a).map(|x| x.data).unwrap_or_default() }
    fn lamports(&self, a: &Address) -> u64 { self.svm.get_account(a).map(|x| x.lamports).unwrap_or(0) }
    fn vrf_slot(&self, req: &Address) -> u32 { u32_at(&self.data(req), 152) }
    fn status(&self, req: &Address) -> u8 { self.data(req)[156] }
    fn requested_at(&self, req: &Address) -> u64 { u64_at(&self.data(req), 160) }
    fn randomness(&self, req: &Address) -> [u8; 32] { self.data(req)[192..224].try_into().unwrap() }
    fn stored_slot_hash(&self, req: &Address) -> [u8; 32] { self.data(req)[624..656].try_into().unwrap() }
    fn oracle_u64(&self, off: usize) -> u64 { u64_at(&self.data(&self.oracle), off) }
    fn rent(&self, len: usize) -> u64 { self.svm.minimum_balance_for_rent_exemption(len) }
    fn now(&self) -> u64 { self.svm.get_sysvar::<solana_clock::Clock>().slot }
    fn warp(&mut self, by: u64) {
        let now = self.now();
        self.svm.warp_to_slot(now + by);
    }
    fn chain_slot_hash(&self, slot: u64) -> [u8; 32] {
        let sh = self.svm.get_sysvar::<SlotHashes>();
        sh.get(&slot).expect("slot hash recorded").to_bytes()
    }
    /// The output the crate computes for this request under `key`, with the chain's slot hash.
    fn expected(&self, key: &SecretKey, req: &Address) -> [u8; 32] {
        let h = self.chain_slot_hash(self.requested_at(req));
        key.evaluate(Slot::new(self.vrf_slot(req)).unwrap(), &message(req, &h)).to_bytes()
    }
}

fn custom(r: &Res, code: u32) -> bool { matches!(r, Err(e) if e.contains(&format!("Custom({code})"))) }
fn seed(n: u8) -> [u8; 32] { [n; 32] }

// ── core flow ──────────────────────────────────────────────────────────────

#[test]
fn fulfil_matches_anthropic_crate_and_pays_fee() {
    let mut e = Env::new(SOL);
    let alice = e.user();
    let req = e.request(&alice, seed(9)).unwrap();
    assert_eq!(e.vrf_slot(&req), 0);
    assert_eq!(e.lamports(&req), e.rent(REQUEST_LEN) + FEE);
    assert_eq!(e.oracle_u64(176), PENALTY, "penalty locked");

    let oracle_before = e.lamports(&e.oracle);
    let relayer = e.user(); // anyone may submit the proof
    let cu = e.fulfill(&relayer, &req).unwrap();
    println!("fulfil CU = {cu}");
    assert!(cu < 30_000, "fulfil used {cu} CU");

    let h = e.chain_slot_hash(e.requested_at(&req));
    assert_eq!(e.stored_slot_hash(&req), h, "the request records the slot hash it used");
    let expected = e.key.evaluate(Slot::new(0).unwrap(), &message(&req, &h)).to_bytes();
    assert_eq!(e.randomness(&req), expected, "on-chain output equals the crate's evaluate()");
    assert_eq!(e.status(&req), 1);
    assert_eq!(e.lamports(&e.oracle), oracle_before + FEE);
    assert_eq!(e.lamports(&req), e.rent(REQUEST_LEN));
    assert_eq!(e.oracle_u64(176), 0, "penalty unlocked");
    assert_eq!(e.oracle_u64(184), 0);
    assert_eq!(e.oracle_u64(200), 1);

    // The crate's own verifier agrees on the same proof and message.
    let slot = Slot::new(0).unwrap();
    let proof = Proof::from_bytes(&e.key.prove(slot).to_bytes()).unwrap();
    assert_eq!(e.key.public_key().verify(slot, &message(&req, &h), &proof).unwrap().to_bytes(), expected);
}

#[test]
fn slots_are_assigned_in_order_and_each_output_differs() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let mut reqs = vec![];
    for n in 0..5u8 {
        let req = e.request(&u, seed(n)).unwrap();
        assert_eq!(e.vrf_slot(&req), n as u32);
        reqs.push(req);
    }
    for req in reqs.iter().rev() {
        e.fulfill(&u, req).unwrap();
        assert_eq!(e.randomness(req), e.expected(&e.key, req));
    }
    let rs: Vec<_> = reqs.iter().map(|q| e.randomness(q)).collect();
    for i in 0..rs.len() {
        for j in i + 1..rs.len() {
            assert_ne!(rs[i], rs[j]);
        }
    }
    assert_eq!(u32_at(&e.data(&e.oracle), 88), 5);
}

#[test]
fn every_tampered_proof_is_rejected() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    let good = e.prove(&e.key, 0);
    let mut positions = vec![0usize, 15];
    for level in 0..20 {
        positions.push(16 + 32 * level + (level % 32));
    }
    positions.push(655);
    for &p in &positions {
        let mut bad = good.clone();
        bad[p] ^= 1;
        assert!(custom(&e.fulfill_with(&u, &req, &bad), 6006), "flip at byte {p} accepted");
    }
    let other_slot = e.prove(&e.key, 1);
    assert!(custom(&e.fulfill_with(&u, &req, &other_slot), 6006));
    let foreign = e.prove(&new_key(2), 0);
    assert!(custom(&e.fulfill_with(&u, &req, &foreign), 6006));
    assert!(custom(&e.fulfill_with(&u, &req, &good[..655]), 6006));
    let mut long = good.clone();
    long.push(0);
    assert!(custom(&e.fulfill_with(&u, &req, &long), 6006));
    assert_eq!(e.status(&req), 0);
    e.fulfill_with(&u, &req, &good).unwrap();
}

#[test]
fn a_request_is_fulfilled_once() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    e.fulfill(&u, &req).unwrap();
    let first = e.randomness(&req);
    assert!(custom(&e.fulfill(&u, &req), 6005));
    assert_eq!(e.randomness(&req), first);
}

#[test]
fn fulfil_needs_the_request_slot_hash() {
    let mut e = Env::new(SOL);
    let u = e.user();
    // Same slot as the request: its hash does not exist yet.
    let req = e.request(&u, seed(1)).unwrap();
    let proof = e.prove(&e.key, 0);
    let ix = e.fulfill_ix(&req, &proof);
    assert!(custom(&e.send("same-slot", &[&u], vec![ix]), 6016));
    // A fake SlotHashes account is refused.
    let mut ix = e.fulfill_ix(&req, &proof);
    ix.accounts[2] = r(Keypair::new().pubkey());
    e.warp(1);
    assert!(e.send("fake sysvar", &[&u], vec![ix]).is_err());
    // From the next slot it works.
    e.fulfill_with(&u, &req, &proof).unwrap();

    // Past the 512-slot window the hash is gone; the requester cancels instead.
    let req2 = e.request(&u, seed(2)).unwrap();
    e.warp(600);
    assert!(custom(&e.fulfill(&u, &req2), 6016));
    let cancel = Instruction { program_id: id(), accounts: vec![ws(u.pubkey()), w(e.oracle), w(req2)], data: vec![7] };
    e.send("cancel", &[&u], vec![cancel]).unwrap();
}

#[test]
fn same_seed_twice_is_refused_and_other_requesters_are_separate() {
    let mut e = Env::new(SOL);
    let (a, b) = (e.user(), e.user());
    let ra = e.request(&a, seed(3)).unwrap();
    assert!(e.request(&a, seed(3)).is_err(), "same requester + seed must fail");
    let rb = e.request(&b, seed(3)).unwrap();
    assert_ne!(ra, rb);
}

#[test]
fn wrong_pda_and_wrong_oracle_are_refused() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let (_, mut ix) = e.request_ix(&u.pubkey(), seed(1), None);
    let fake = Keypair::new();
    ix.accounts[2] = ws(fake.pubkey());
    assert!(custom(&e.send("x", &[&u, &fake], vec![ix]), 6014));

    let req = e.request(&u, seed(1)).unwrap();
    let other_auth = e.user();
    let ix = init_ix(&other_auth.pubkey(), &new_key(3), 0, 0, 100);
    let other_oracle = ix.accounts[1].pubkey;
    e.send("init2", &[&other_auth], vec![ix]).unwrap();
    let proof = e.prove(&e.key, 0);
    let mut ix = e.fulfill_ix(&req, &proof);
    ix.accounts[0] = w(other_oracle);
    e.warp(1);
    assert!(custom(&e.send("f", &[&u], vec![ix]), 6000));
}

#[test]
fn cancel_only_after_deadline_and_pays_fee_plus_penalty() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    let cancel = |e: &Env, who: &Address| Instruction { program_id: id(), accounts: vec![ws(*who), w(e.oracle), w(req)], data: vec![7] };
    let ix = cancel(&e, &u.pubkey());
    assert!(custom(&e.send("cancel", &[&u], vec![ix]), 6007));
    e.warp(TIMEOUT + 1);
    let stranger = e.user();
    let ix = cancel(&e, &stranger.pubkey());
    assert!(custom(&e.send("cancel", &[&stranger], vec![ix]), 6012));

    let (u_before, o_before) = (e.lamports(&u.pubkey()), e.lamports(&e.oracle));
    let ix = cancel(&e, &u.pubkey());
    e.send("cancel", &[&u], vec![ix]).unwrap();
    assert_eq!(e.status(&req), 2);
    assert_eq!(e.lamports(&u.pubkey()), u_before + FEE + PENALTY - TX_FEE);
    assert_eq!(e.lamports(&e.oracle), o_before - PENALTY);
    assert_eq!(e.oracle_u64(176), 0);
    assert_eq!(e.oracle_u64(208), 1);
    assert!(custom(&e.fulfill(&u, &req), 6005));
}

#[test]
fn late_fulfil_before_cancel_still_works() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    e.warp(TIMEOUT * 3);
    e.fulfill(&u, &req).unwrap();
    let ix = Instruction { program_id: id(), accounts: vec![ws(u.pubkey()), w(e.oracle), w(req)], data: vec![7] };
    assert!(custom(&e.send("cancel", &[&u], vec![ix]), 6005));
}

#[test]
fn stake_must_back_every_pending_penalty() {
    let mut e = Env::new(0);
    let topup = e.rent(ORACLE_LEN) + 2 * PENALTY - e.lamports(&e.oracle);
    let a = e.authority.insecure_clone();
    let oracle = e.oracle;
    e.transfer(&a, &oracle, topup);
    let u = e.user();
    e.request(&u, seed(1)).unwrap();
    let r2 = e.request(&u, seed(2)).unwrap();
    assert!(custom(&e.request(&u, seed(3)).map(|_| 0), 6004));
    e.fulfill(&u, &r2).unwrap();
    e.request(&u, seed(3)).unwrap();
}

#[test]
fn withdraw_keeps_rent_plus_locked_and_needs_authority() {
    let mut e = Env::new(SOL);
    let u = e.user();
    e.request(&u, seed(1)).unwrap();
    let a = e.authority.insecure_clone();
    let dest = Keypair::new().pubkey();
    let free = e.lamports(&e.oracle) - e.rent(ORACLE_LEN) - PENALTY;
    let wd = |e: &Env, auth: &Address, amt: u64| Instruction {
        program_id: id(),
        accounts: vec![rs(*auth), w(e.oracle), w(dest)],
        data: [vec![3u8], amt.to_le_bytes().to_vec()].concat(),
    };
    let ix = wd(&e, &a.pubkey(), free + 1);
    assert!(custom(&e.send("wd", &[&a], vec![ix]), 6013));
    let ix = wd(&e, &u.pubkey(), 1);
    assert!(custom(&e.send("wd", &[&u], vec![ix]), 6001));
    let ix = wd(&e, &a.pubkey(), free);
    e.send("wd", &[&a], vec![ix]).unwrap();
    assert_eq!(e.lamports(&dest), free);
    assert_eq!(e.lamports(&e.oracle), e.rent(ORACLE_LEN) + PENALTY);
}

fn rotate_ix(e: &Env, authority: &Address, key: &SecretKey) -> Instruction {
    Instruction { program_id: id(), accounts: vec![rs(*authority), w(e.oracle)], data: [vec![1u8], key.public_key().to_bytes().to_vec()].concat() }
}

#[test]
fn rotation_waits_150_slots_and_old_requests_keep_their_key() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let old_req = e.request(&u, seed(1)).unwrap();
    let key2 = new_key(7);
    let a = e.authority.insecure_clone();
    let bad = rotate_ix(&e, &u.pubkey(), &key2);
    assert!(custom(&e.send("rot", &[&u], vec![bad]), 6001));
    let ix = rotate_ix(&e, &a.pubkey(), &key2);
    e.send("rot", &[&a], vec![ix]).unwrap();

    let mid = e.request(&u, seed(2)).unwrap();
    assert_eq!(e.vrf_slot(&mid), 1);
    e.warp(150);
    let new_req = e.request(&u, seed(3)).unwrap();
    assert_eq!(e.vrf_slot(&new_req), 0, "new key starts at slot 0");
    assert_eq!(u32_at(&e.data(&e.oracle), 92), 2, "key_count");
    assert_eq!(&e.data(&new_req)[104..152], &key2.public_key().to_bytes()[..]);

    e.fulfill(&u, &old_req).unwrap();
    e.fulfill(&u, &mid).unwrap();
    let wrong = e.prove(&e.key, 0);
    assert!(custom(&e.fulfill_with(&u, &new_req, &wrong), 6006));
    let right = e.prove(&key2, 0);
    e.fulfill_with(&u, &new_req, &right).unwrap();
    assert_eq!(e.randomness(&new_req), e.expected(&key2, &new_req));
}

#[test]
fn close_returns_rent_only_when_done() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    let close = Instruction { program_id: id(), accounts: vec![ws(u.pubkey()), w(req)], data: vec![8] };
    assert!(custom(&e.send("close", &[&u], vec![close.clone()]), 6008));
    e.fulfill(&u, &req).unwrap();
    let before = e.lamports(&u.pubkey());
    e.send("close", &[&u], vec![close]).unwrap();
    assert_eq!(e.lamports(&u.pubkey()), before + e.rent(REQUEST_LEN) - TX_FEE);
    assert!(e.svm.get_account(&req).map(|a| a.lamports == 0).unwrap_or(true));
}

#[test]
fn terms_are_validated_and_snapshotted() {
    let mut e = Env::new(SOL);
    let a = e.authority.insecure_clone();
    let st = |e: &Env, fee: u64, pen: u64, t: u64| Instruction {
        program_id: id(),
        accounts: vec![rs(a.pubkey()), w(e.oracle)],
        data: [vec![2u8], fee.to_le_bytes().to_vec(), pen.to_le_bytes().to_vec(), t.to_le_bytes().to_vec()].concat(),
    };
    for bad_timeout in [49u64, 401] {
        let ix = st(&e, 1, 1, bad_timeout);
        assert!(custom(&e.send("t", &[&a], vec![ix]), 6002), "timeout {bad_timeout}");
    }
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    let ix = st(&e, 7, 8, 60);
    e.send("t", &[&a], vec![ix]).unwrap();
    assert_eq!(u64_at(&e.data(&req), 168), FEE, "old request keeps its fee");
    let req2 = e.request(&u, seed(2)).unwrap();
    assert_eq!(u64_at(&e.data(&req2), 168), 7);
    assert_eq!(u64_at(&e.data(&req2), 176), 8);
    let before = e.oracle_u64(176);
    e.fulfill(&u, &req).unwrap();
    assert_eq!(e.oracle_u64(176), before - PENALTY);
}

#[test]
fn callback_cannot_target_cryptomania_itself() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let (_, ix) = e.request_ix(&u.pubkey(), seed(1), Some((id(), vec![1], vec![])));
    assert!(custom(&e.send("r", &[&u], vec![ix]), 6011));
    let (_, ix) = e.request_ix(&u.pubkey(), seed(2), Some((flip_id(), vec![0; 33], vec![])));
    assert!(custom(&e.send("r", &[&u], vec![ix]), 6011), "data over 32 bytes");
}

#[test]
fn many_requests_cost_report() {
    let mut e = Env::new(10 * SOL);
    let u = e.user();
    for n in 0..20u8 {
        let req = e.request(&u, seed(n)).unwrap();
        e.fulfill(&u, &req).unwrap();
    }
    let max = |l: &str| e.cu.iter().filter(|(x, _)| x == l).map(|(_, c)| *c).max().unwrap();
    println!("max CU: request {} fulfil {}", max("request"), max("fulfill"));
    assert!(max("fulfill") < 30_000);
}

#[test]
fn top_slot_works_and_the_key_then_runs_out() {
    let mut e = Env::new(SOL);
    // Jump the counter to the last slot (a byte write; reaching it honestly takes 2^20 requests).
    let mut acct = e.svm.get_account(&e.oracle).unwrap();
    acct.data[88..92].copy_from_slice(&((1u32 << 20) - 1).to_le_bytes());
    e.svm.set_account(e.oracle, acct).unwrap();
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    assert_eq!(e.vrf_slot(&req), (1 << 20) - 1);
    e.fulfill(&u, &req).unwrap();
    assert_eq!(e.randomness(&req), e.expected(&e.key, &req));
    assert!(custom(&e.request(&u, seed(2)).map(|_| 0), 6003));
}

// ── review fixes ───────────────────────────────────────────────────────────

#[test]
fn fix_2_requester_bounds_stop_a_fee_hike() {
    let mut e = Env::new(SOL);
    let u = e.user();
    let quoted = e.terms();
    let a = e.authority.insecure_clone();
    let hike = Instruction {
        program_id: id(),
        accounts: vec![rs(a.pubkey()), w(e.oracle)],
        data: [vec![2u8], (9 * SOL).to_le_bytes().to_vec(), PENALTY.to_le_bytes().to_vec(), TIMEOUT.to_le_bytes().to_vec()].concat(),
    };
    e.send("hike", &[&a], vec![hike]).unwrap();
    let (_, ix) = e.request_ix_with(&u.pubkey(), seed(1), quoted, None);
    assert!(custom(&e.send("r", &[&u], vec![ix]), 6015), "fee above max_fee");
    // Penalty cut and timeout stretch are caught too.
    let (_, ix) = e.request_ix_with(&u.pubkey(), seed(2), (9 * SOL, PENALTY + 1, TIMEOUT), None);
    assert!(custom(&e.send("r", &[&u], vec![ix]), 6015), "penalty below min");
    let (_, ix) = e.request_ix_with(&u.pubkey(), seed(3), (9 * SOL, PENALTY, TIMEOUT - 1), None);
    assert!(custom(&e.send("r", &[&u], vec![ix]), 6015), "timeout above max");
}

#[test]
fn fix_3_output_depends_on_the_unknown_slot_hash() {
    // v1's attack: the authority, who knows every slot's output in advance, pads the slot counter
    // until the victim's slot has the output it wants. In v2 the output also hashes the slot hash
    // of the victim's landing slot, which nobody knows when the victim's request is sent.
    let mut e = Env::new(SOL);
    let u = e.user();
    let req = e.request(&u, seed(1)).unwrap();
    let slot = Slot::new(e.vrf_slot(&req)).unwrap();
    // What the authority could compute before the request landed: the output under any guess of
    // the slot hash.
    let guess = [0u8; 32];
    let predicted = e.key.evaluate(slot, &message(&req, &guess)).to_bytes();
    e.fulfill(&u, &req).unwrap();
    assert_ne!(e.randomness(&req), predicted);
    assert_eq!(e.randomness(&req), e.expected(&e.key, &req));
}

#[test]
fn fix_4_rotating_back_to_the_current_or_pending_key_is_refused() {
    let mut e = Env::new(SOL);
    let a = e.authority.insecure_clone();
    let same = new_key(1);
    let ix = rotate_ix(&e, &a.pubkey(), &same);
    assert!(custom(&e.send("rot", &[&a], vec![ix]), 6017), "current key");
    let key2 = new_key(5);
    let ix = rotate_ix(&e, &a.pubkey(), &key2);
    e.send("rot", &[&a], vec![ix]).unwrap();
    let ix = rotate_ix(&e, &a.pubkey(), &key2);
    assert!(custom(&e.send("rot", &[&a], vec![ix]), 6017), "pending key");
}

#[test]
fn fix_5_prefunded_pdas_are_adopted() {
    let mut svm = bare_svm();
    let authority = Keypair::new();
    let griefer = Keypair::new();
    svm.airdrop(&authority.pubkey(), 10 * SOL).unwrap();
    svm.airdrop(&griefer.pubkey(), SOL).unwrap();
    let oracle = pda(&[b"oracle", authority.pubkey().as_ref()], &id());
    let dust = svm.minimum_balance_for_rent_exemption(0);
    let pre = solana_system_interface::instruction::transfer(&griefer.pubkey(), &oracle, dust);
    let tx = Transaction::new_signed_with_payer(&[pre], Some(&griefer.pubkey()), &[&griefer], svm.latest_blockhash());
    svm.send_transaction(tx).unwrap();
    let key = new_key(1);
    let init = init_ix(&authority.pubkey(), &key, FEE, PENALTY, TIMEOUT);
    let tx = Transaction::new_signed_with_payer(&[init], Some(&authority.pubkey()), &[&authority], svm.latest_blockhash());
    svm.send_transaction(tx).expect("InitOracle adopts a pre-funded oracle PDA");
    let acct = svm.get_account(&oracle).unwrap();
    assert_eq!(acct.owner, id());
    assert_eq!(acct.lamports, svm.minimum_balance_for_rent_exemption(ORACLE_LEN).max(dust));

    // A request PDA squatted with dust is adopted too, and the dust goes back on close.
    let mut e = Env::new(SOL);
    let u = e.user();
    let g = e.user();
    let req = pda(&[b"request", e.oracle.as_ref(), u.pubkey().as_ref(), &seed(4)], &id());
    e.transfer(&g, &req, dust);
    let made = e.request(&u, seed(4)).unwrap();
    assert_eq!(made, req);
    assert_eq!(e.lamports(&req), e.rent(REQUEST_LEN) + FEE);
    e.fulfill(&u, &req).unwrap();
    assert_eq!(e.randomness(&req), e.expected(&e.key, &req));

    // An account that already holds data is not adopted.
    let mut e2 = Env::new(SOL);
    let u2 = e2.user();
    let target = pda(&[b"request", e2.oracle.as_ref(), u2.pubkey().as_ref(), &seed(5)], &id());
    e2.svm.set_account(target, solana_account::Account { lamports: SOL, data: vec![1; 8], owner: sys(), executable: false, rent_epoch: 0 }).unwrap();
    assert!(custom(&e2.request(&u2, seed(5)).map(|_| 0), 6018));
}

// ── coinflip: the callback path ────────────────────────────────────────────

fn flip_accounts(e: &Env, player: &Address, s: [u8; 32]) -> (Address, Address, Address) {
    let flip = pda(&[b"flip", player.as_ref(), &s], &flip_id());
    let requester = pda(&[b"requester"], &flip_id());
    let req = pda(&[b"request", e.oracle.as_ref(), requester.as_ref(), flip.as_ref()], &id());
    (flip, requester, req)
}

fn flip_ix(e: &Env, player: &Address, s: [u8; 32], guess: u8, max_fee: u64, min_penalty: u64) -> Instruction {
    let (flip, requester, req) = flip_accounts(e, player, s);
    let mut d = vec![0u8];
    d.extend_from_slice(&s);
    d.push(guess);
    d.extend_from_slice(&max_fee.to_le_bytes());
    d.extend_from_slice(&min_penalty.to_le_bytes());
    Instruction { program_id: flip_id(), accounts: vec![ws(*player), w(flip), w(requester), w(e.oracle), w(req), r(sys()), r(id())], data: d }
}

fn start_flip(e: &mut Env, player: &Keypair, s: [u8; 32], guess: u8) -> (Address, Address) {
    let ix = flip_ix(e, &player.pubkey(), s, guess, FEE, PENALTY);
    e.send("flip", &[player], vec![ix]).unwrap();
    let (flip, _, req) = flip_accounts(e, &player.pubkey(), s);
    (flip, req)
}

fn callback_ix(req: Address, flip: Address) -> Instruction {
    let requester = pda(&[b"requester"], &flip_id());
    let identity = pda(&[b"identity", requester.as_ref()], &id());
    Instruction { program_id: id(), accounts: vec![w(req), r(flip_id()), r(identity), w(flip)], data: vec![6] }
}

fn finish_ix(e: &Env, player: &Address, flip: Address, req: Address, refund: bool) -> Instruction {
    let requester = pda(&[b"requester"], &flip_id());
    Instruction {
        program_id: flip_id(),
        accounts: vec![ws(*player), w(flip), w(requester), w(e.oracle), w(req), r(id()), r(sys())],
        data: vec![if refund { 2 } else { 3 }],
    }
}

#[test]
fn coinflip_settles_through_the_callback_once_then_closes() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let start = e.lamports(&p.pubkey());
    let (flip, req) = start_flip(&mut e, &p, seed(42), 1);
    assert_eq!(e.status(&req), 0);
    assert_eq!(e.data(&req)[157], 1, "callback waiting");

    // Fulfil, then the callback in its own transaction, as the oracle node does.
    e.fulfill(&p, &req).unwrap();
    let cu = e.send("callback", &[&p], vec![callback_ix(req, flip)]).unwrap();
    println!("callback CU = {cu}");
    let rnd = e.randomness(&req);
    let f = e.data(&flip);
    assert_eq!(&f[72..104], &rnd[..], "flip stored the randomness");
    assert_eq!(f[105], if rnd[0] & 1 == 1 { 1 } else { 2 });
    assert_eq!(e.data(&req)[157], 2, "callback done");
    assert!(custom(&e.send("again", &[&p], vec![callback_ix(req, flip)]), 6009));

    // Close: the request's and the flip's rent come back to the player.
    let ix = finish_ix(&e, &p.pubkey(), flip, req, false);
    e.send("close", &[&p], vec![ix]).unwrap();
    assert_eq!(e.lamports(&req), 0);
    assert_eq!(e.lamports(&flip), 0);
    // The player is out exactly the oracle fee and the transaction fees (flip, fulfil, callback,
    // the refused second callback, close).
    assert_eq!(start - e.lamports(&p.pubkey()), FEE + 5 * TX_FEE);
}

#[test]
fn coinflip_callback_accounts_must_match_and_settle_rejects_direct_calls() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let (flip, req) = start_flip(&mut e, &p, seed(5), 0);
    e.fulfill(&p, &req).unwrap();
    let (flip_b, _) = start_flip(&mut e, &p, seed(6), 0);
    assert!(custom(&e.send("cb", &[&p], vec![callback_ix(req, flip_b)]), 6010));
    let requester = pda(&[b"requester"], &flip_id());
    let mut d = vec![1u8];
    d.extend_from_slice(requester.as_ref());
    d.extend_from_slice(req.as_ref());
    d.extend_from_slice(&[1u8; 32]);
    let fake_identity = Keypair::new();
    let direct = Instruction { program_id: flip_id(), accounts: vec![rs(fake_identity.pubkey()), w(flip)], data: d };
    assert!(e.send("direct", &[&p, &fake_identity], vec![direct]).is_err());
    e.send("cb", &[&p], vec![callback_ix(req, flip)]).unwrap();
}

#[test]
fn fix_1_a_forwarded_identity_cannot_settle_someone_elses_flip() {
    let mut e = Env::coinflip_oracle(SOL);
    let attacker = e.user();
    let player = e.user();
    let (flip, _, _) = flip_accounts(&e, &player.pubkey(), seed(7));
    // The attacker's own request, with the attacker program as its callback.
    let (areq, ix) = e.request_ix(&attacker.pubkey(), seed(99), Some((evil_id(), vec![], vec![(flip_id(), false), (flip, true)])));
    e.send("attacker request", &[&attacker], vec![ix]).unwrap();
    let (_, preq) = start_flip(&mut e, &player, seed(7), 1);
    e.fulfill(&attacker, &areq).unwrap();
    // Cryptomania signs as the identity of the ATTACKER's requester; coinflip expects its own.
    let identity = pda(&[b"identity", attacker.pubkey().as_ref()], &id());
    let ix = Instruction { program_id: id(), accounts: vec![w(areq), r(evil_id()), r(identity), r(flip_id()), w(flip)], data: vec![6] };
    let res = e.send("evil callback", &[&attacker], vec![ix]);
    let err = res.expect_err("the forwarded identity must not settle the flip");
    assert!(err.contains("FPr7VQyBeR9FwbXbZZNJhe9xjvgdLCKazk3oH9JoVBwx failed: missing required signature"), "refused by coinflip itself: {err}");
    assert_eq!(e.data(&flip)[105], 0, "flip still waiting");
    // The honest path still settles it.
    e.fulfill(&player, &preq).unwrap();
    e.send("cb", &[&player], vec![callback_ix(preq, flip)]).unwrap();
    assert_ne!(e.data(&flip)[105], 0);
}

#[test]
fn fix_6_coinflip_only_accepts_its_pinned_oracle() {
    let mut e = Env::new(SOL); // some other oracle, e.g. one the player runs
    let p = e.user();
    let ix = flip_ix(&e, &p.pubkey(), seed(1), 1, FEE, PENALTY);
    assert!(e.send("flip", &[&p], vec![ix]).is_err());
}

#[test]
fn fix_7_a_withheld_flip_is_refunded_with_the_penalty() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let start = e.lamports(&p.pubkey());
    let (flip, req) = start_flip(&mut e, &p, seed(3), 1);
    // Too early: Cryptomania refuses the cancel.
    let ix = finish_ix(&e, &p.pubkey(), flip, req, true);
    assert!(custom(&e.send("refund", &[&p], vec![ix]), 6007));
    // Close is for settled flips only.
    let ix = finish_ix(&e, &p.pubkey(), flip, req, false);
    assert!(e.send("close", &[&p], vec![ix]).is_err());
    e.warp(TIMEOUT + 1);
    let stranger = e.user();
    let ix = finish_ix(&e, &stranger.pubkey(), flip, req, true);
    assert!(e.send("refund", &[&stranger], vec![ix]).is_err(), "only the flip's player");
    let ix = finish_ix(&e, &p.pubkey(), flip, req, true);
    e.send("refund", &[&p], vec![ix]).unwrap();
    assert_eq!(e.lamports(&req), 0);
    assert_eq!(e.lamports(&flip), 0);
    assert_eq!(e.lamports(&pda(&[b"requester"], &flip_id())), 0, "the requester PDA keeps nothing");
    // The player gains the penalty and pays only transaction fees (flip, refund, plus the two failed attempts).
    assert_eq!(e.lamports(&p.pubkey()), start + PENALTY - 4 * TX_FEE);
}

#[test]
fn coinflip_player_bounds_are_enforced() {
    let mut e = Env::coinflip_oracle(SOL);
    let p = e.user();
    let ix = flip_ix(&e, &p.pubkey(), seed(1), 1, FEE - 1, PENALTY);
    assert!(custom(&e.send("flip", &[&p], vec![ix]), 6015));
    let ix = flip_ix(&e, &p.pubkey(), seed(2), 1, FEE, PENALTY + 1);
    assert!(custom(&e.send("flip", &[&p], vec![ix]), 6015));
}
