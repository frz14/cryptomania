//! Cryptomania: post-quantum verifiable randomness for Solana.
//!
//! An oracle commits to a Merkle table of 2^20 secrets (one per VRF slot) by publishing its salt
//! and root. Each randomness request is assigned the next unused slot of the oracle's current key.
//! Anyone holding the slot's opening (656 bytes) can fulfil the request; the program checks the
//! opening against the root with SHA-256 only and writes the VRF output as the randomness.
//! See INTERFACE.md for the wire formats.
#![cfg_attr(target_os = "solana", no_std)]

use core::mem::MaybeUninit;

use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{clock::Clock, rent::Rent, slot_hashes::SlotHashes, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

pub mod error;
pub mod state;
pub mod vrf;

use error::Error;
use state::*;

solana_address::declare_id!("CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK");

/// Domain tag of the VRF message: `TAG || program id || request address || slot hash`.
pub const MESSAGE_TAG: &[u8] = b"cryptomania/v2/randomness";
/// A rotated key becomes current this many slots after the rotation (about a minute).
pub const KEY_DELAY_SLOTS: u64 = 150;
pub const MIN_TIMEOUT_SLOTS: u64 = 50;
/// Below the 512 slots that SlotHashes keeps, so a request can always be fulfilled or cancelled.
pub const MAX_TIMEOUT_SLOTS: u64 = 400;

pub mod ix {
    pub const INIT_ORACLE: u8 = 0;
    pub const ROTATE_KEY: u8 = 1;
    pub const SET_TERMS: u8 = 2;
    pub const WITHDRAW: u8 = 3;
    pub const REQUEST: u8 = 4;
    pub const FULFILL: u8 = 5;
    pub const CALLBACK: u8 = 6;
    pub const CANCEL: u8 = 7;
    pub const CLOSE: u8 = 8;
}

program_entrypoint!(process_instruction);
nostd_panic_handler!();
no_allocator!();

fn process_instruction(_program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (disc, data) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match *disc {
        ix::INIT_ORACLE => init_oracle(accounts, data),
        ix::ROTATE_KEY => rotate_key(accounts, data),
        ix::SET_TERMS => set_terms(accounts, data),
        ix::WITHDRAW => withdraw(accounts, data),
        ix::REQUEST => request(accounts, data),
        ix::FULFILL => fulfill(accounts, data),
        ix::CALLBACK => callback(accounts, data),
        ix::CANCEL => cancel(accounts, data),
        ix::CLOSE => close(accounts, data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

// ── helpers ─────────────────────────────────────────────────────────────

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProgramError> {
        if self.0.len() < n {
            return Err(ProgramError::InvalidInstructionData);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProgramError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u8(&mut self) -> Result<u8, ProgramError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, ProgramError> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn end(&self) -> ProgramResult {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProgramError::InvalidInstructionData)
        }
    }
}

fn check_terms(timeout: u64) -> ProgramResult {
    if !(MIN_TIMEOUT_SLOTS..=MAX_TIMEOUT_SLOTS).contains(&timeout) {
        return Err(Error::BadTerms.into());
    }
    Ok(())
}

/// Makes a due pending key current. A key is current only from its activation slot, so the
/// authority cannot swap keys in response to a request it has already seen.
fn activate_pending(o: &mut Oracle, now: u64) {
    let at = u64_of(&o.pending_activation);
    if at != 0 && now >= at {
        o.salt = o.pending_salt;
        o.root = o.pending_root;
        o.next_slot = 0u32.to_le_bytes();
        o.key_count = (u32_of(&o.key_count) + 1).to_le_bytes();
        o.pending_salt = [0; 16];
        o.pending_root = [0; 32];
        o.pending_activation = [0; 8];
    }
}

fn authority_view<'a>(authority: &AccountView, oracle: &'a mut AccountView) -> Result<&'a mut Oracle, ProgramError> {
    if !authority.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    // SAFETY: the only view of the oracle in each caller.
    let o: &mut Oracle = unsafe { view(oracle, &ORACLE_DISC)? };
    if &o.authority != authority.address().as_array() {
        return Err(Error::NotAuthority.into());
    }
    Ok(o)
}

fn sub(a: u64, b: u64) -> Result<u64, ProgramError> {
    a.checked_sub(b).ok_or(ProgramError::ArithmeticOverflow)
}
fn add(a: u64, b: u64) -> Result<u64, ProgramError> {
    a.checked_add(b).ok_or(ProgramError::ArithmeticOverflow)
}

/// Creates a PDA, or adopts one that someone pre-funded: a plain transfer to a PDA would otherwise
/// make CreateAccount fail for good. Tops it up to `lamports`, then allocates and assigns it.
fn create_pda(payer: &AccountView, target: &AccountView, lamports: u64, space: usize, signers: &[Signer]) -> ProgramResult {
    let held = target.lamports();
    if held == 0 {
        return CreateAccount { from: payer, to: target, lamports, space: space as u64, owner: &ID }.invoke_signed(signers);
    }
    if !target.owned_by(&pinocchio_system::ID) || target.data_len() != 0 {
        return Err(Error::AccountInUse.into());
    }
    if held < lamports {
        Transfer { from: payer, to: target, lamports: lamports - held }.invoke()?;
    }
    Allocate { account: target, space: space as u64 }.invoke_signed(signers)?;
    Assign { account: target, owner: &ID }.invoke_signed(signers)
}

/// Moves lamports out of an account this program owns.
fn pay(from: &mut AccountView, to: &mut AccountView, amount: u64) -> ProgramResult {
    if amount == 0 {
        return Ok(());
    }
    from.set_lamports(sub(from.lamports(), amount)?);
    to.set_lamports(add(to.lamports(), amount)?);
    Ok(())
}

// ── oracle administration ───────────────────────────────────────────────

/// Accounts: authority (signer, writable, pays rent), oracle PDA ["oracle", authority] (writable),
/// system program. Data: salt (16), root (32), fee (u64), penalty (u64), timeout (u64).
fn init_oracle(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, oracle, _system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !authority.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let mut r = Reader(data);
    let salt: [u8; 16] = r.array()?;
    let root: [u8; 32] = r.array()?;
    let (fee, penalty, timeout) = (r.u64()?, r.u64()?, r.u64()?);
    r.end()?;
    check_terms(timeout)?;

    let (address, bump) = Address::derive_program_address(&[ORACLE_SEED, authority.address().as_ref()], &ID)
        .ok_or(ProgramError::InvalidSeeds)?;
    if &address != oracle.address() {
        return Err(Error::WrongPda.into());
    }
    let bump_bytes = [bump];
    let seeds = [Seed::from(ORACLE_SEED), Seed::from(authority.address().as_ref()), Seed::from(&bump_bytes)];
    // Fails once the oracle exists (no longer a system account), so it is initialised once.
    let rent = Rent::get()?.try_minimum_balance(ORACLE_LEN)?;
    create_pda(authority, oracle, rent, ORACLE_LEN, &[Signer::from(&seeds)])?;

    // SAFETY: freshly created and owned by us; zeroed data; set the discriminator first.
    let o: &mut Oracle = unsafe {
        oracle.borrow_unchecked_mut()[..8].copy_from_slice(&ORACLE_DISC);
        view(oracle, &ORACLE_DISC)?
    };
    o.authority = *authority.address().as_array();
    o.salt = salt;
    o.root = root;
    o.key_count = 1u32.to_le_bytes();
    o.fee = fee.to_le_bytes();
    o.penalty = penalty.to_le_bytes();
    o.timeout = timeout.to_le_bytes();
    o.bump = bump;
    Ok(())
}

/// Accounts: authority (signer), oracle (writable). Data: salt (16), root (32).
/// The new key becomes current `KEY_DELAY_SLOTS` from now. Requests already made keep their key.
fn rotate_key(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, oracle, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut r = Reader(data);
    let salt: [u8; 16] = r.array()?;
    let root: [u8; 32] = r.array()?;
    r.end()?;
    let now = Clock::get()?.slot;
    let o = authority_view(authority, oracle)?;
    activate_pending(o, now);
    // Opened slots of a key are public, so a key must never come back. The program can only catch
    // the current and pending keys; the oracle node must never reuse a seed.
    let pending = u64_of(&o.pending_activation) != 0;
    if (salt == o.salt && root == o.root) || (pending && salt == o.pending_salt && root == o.pending_root) {
        return Err(Error::KeyReused.into());
    }
    o.pending_salt = salt;
    o.pending_root = root;
    o.pending_activation = add(now, KEY_DELAY_SLOTS)?.to_le_bytes();
    Ok(())
}

/// Accounts: authority (signer), oracle (writable). Data: fee, penalty, timeout (u64 each).
/// Applies to new requests only; each request keeps the terms it was made under.
fn set_terms(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, oracle, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut r = Reader(data);
    let (fee, penalty, timeout) = (r.u64()?, r.u64()?, r.u64()?);
    r.end()?;
    check_terms(timeout)?;
    let o = authority_view(authority, oracle)?;
    o.fee = fee.to_le_bytes();
    o.penalty = penalty.to_le_bytes();
    o.timeout = timeout.to_le_bytes();
    Ok(())
}

/// Accounts: authority (signer), oracle (writable), recipient (writable). Data: amount (u64).
/// The oracle keeps at least its rent plus the penalties of its pending requests.
fn withdraw(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, oracle, recipient, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut r = Reader(data);
    let amount = r.u64()?;
    r.end()?;
    let locked = u64_of(&authority_view(authority, oracle)?.locked);
    let floor = add(Rent::get()?.try_minimum_balance(ORACLE_LEN)?, locked)?;
    if sub(oracle.lamports(), amount).map_or(true, |left| left < floor) {
        return Err(Error::BelowLocked.into());
    }
    pay(oracle, recipient, amount)
}

// ── requests ────────────────────────────────────────────────────────────

/// Accounts: requester (signer, writable, pays rent + fee), oracle (writable),
/// request PDA ["request", oracle, requester, seed] (writable), system program.
/// Data: seed (32), max_fee (u64), min_penalty (u64), max_timeout (u64), has_callback (u8). If 1: callback program (32), data length (u8, ≤ 32),
/// data, account count (u8, ≤ 10), then per account its address (32) and writable flag (u8, 0/1).
fn request(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [requester, oracle, request, _system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !requester.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let mut r = Reader(data);
    let seed: [u8; 32] = r.array()?;
    let (max_fee, min_penalty, max_timeout) = (r.u64()?, r.u64()?, r.u64()?);
    let has_callback = r.u8()?;
    let mut cb_program = [0u8; 32];
    let mut cb_data = [0u8; MAX_CALLBACK_DATA];
    let mut cb_accounts = [[0u8; 33]; MAX_CALLBACK_ACCOUNTS];
    let (mut cb_data_len, mut cb_len) = (0usize, 0usize);
    match has_callback {
        0 => {}
        1 => {
            cb_program = r.array()?;
            if cb_program == *ID.as_array() || cb_program == [0; 32] {
                return Err(Error::BadCallback.into());
            }
            cb_data_len = r.u8()? as usize;
            if cb_data_len > MAX_CALLBACK_DATA {
                return Err(Error::BadCallback.into());
            }
            cb_data[..cb_data_len].copy_from_slice(r.take(cb_data_len)?);
            cb_len = r.u8()? as usize;
            if cb_len > MAX_CALLBACK_ACCOUNTS {
                return Err(Error::BadCallback.into());
            }
            for entry in cb_accounts.iter_mut().take(cb_len) {
                *entry = r.array()?;
                if entry[32] > 1 {
                    return Err(Error::BadCallback.into());
                }
            }
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    r.end()?;

    let now = Clock::get()?.slot;
    let rent = Rent::get()?;
    let oracle_rent = rent.try_minimum_balance(ORACLE_LEN)?;
    let oracle_lamports = oracle.lamports();
    let oracle_address = *oracle.address().as_array();
    // SAFETY: the only view of the oracle here; dropped before any CPI below touches it (none does).
    let o: &mut Oracle = unsafe { view(oracle, &ORACLE_DISC)? };
    activate_pending(o, now);
    let vrf_slot = u32_of(&o.next_slot);
    if vrf_slot >= vrf::SLOTS {
        return Err(Error::KeyExhausted.into());
    }
    let (fee, penalty, timeout) = (u64_of(&o.fee), u64_of(&o.penalty), u64_of(&o.timeout));
    // Re-checked here too, so an oracle carried over from an older build can't issue a request
    // that outlives its slot hash.
    check_terms(timeout)?;
    // The requester names the worst terms it accepts, so the authority cannot change them under a
    // request in flight.
    if fee > max_fee || penalty < min_penalty || timeout > max_timeout {
        return Err(Error::TermsChanged.into());
    }
    let locked = add(u64_of(&o.locked), penalty)?;
    // Every pending request's penalty is backed by stake the authority cannot withdraw.
    if oracle_lamports < add(oracle_rent, locked)? {
        return Err(Error::InsufficientStake.into());
    }

    let (address, bump) = Address::derive_program_address(
        &[REQUEST_SEED, &oracle_address, requester.address().as_ref(), &seed],
        &ID,
    )
    .ok_or(ProgramError::InvalidSeeds)?;
    if &address != request.address() {
        return Err(Error::WrongPda.into());
    }

    o.next_slot = (vrf_slot + 1).to_le_bytes();
    o.locked = locked.to_le_bytes();
    o.pending_count = add(u64_of(&o.pending_count), 1)?.to_le_bytes();
    o.total_requests = add(u64_of(&o.total_requests), 1)?.to_le_bytes();
    let (salt, root) = (o.salt, o.root);

    let bump_bytes = [bump];
    let seeds = [
        Seed::from(REQUEST_SEED),
        Seed::from(&oracle_address),
        Seed::from(requester.address().as_ref()),
        Seed::from(&seed),
        Seed::from(&bump_bytes),
    ];
    // The fee rides in the request account until fulfilment. Fails if the request exists already.
    let need = add(rent.try_minimum_balance(REQUEST_LEN)?, fee)?;
    create_pda(requester, request, need, REQUEST_LEN, &[Signer::from(&seeds)])?;

    // SAFETY: freshly created and owned by us; set the discriminator first.
    let q: &mut Request = unsafe {
        request.borrow_unchecked_mut()[..8].copy_from_slice(&REQUEST_DISC);
        view(request, &REQUEST_DISC)?
    };
    q.oracle = oracle_address;
    q.requester = *requester.address().as_array();
    q.seed = seed;
    q.salt = salt;
    q.root = root;
    q.vrf_slot = vrf_slot.to_le_bytes();
    q.status = STATUS_PENDING;
    q.callback_state = if has_callback == 1 { CALLBACK_WAITING } else { CALLBACK_NONE };
    q.callback_accounts_len = cb_len as u8;
    q.callback_data_len = cb_data_len as u8;
    q.requested_at = now.to_le_bytes();
    q.fee = fee.to_le_bytes();
    q.penalty = penalty.to_le_bytes();
    q.deadline = add(now, timeout)?.to_le_bytes();
    q.callback_program = cb_program;
    q.callback_data = cb_data;
    q.callback_accounts = cb_accounts;
    q.bump = bump;
    Ok(())
}

/// Accounts: oracle (writable), request (writable), SlotHashes sysvar. Data: the 656-byte opening of
/// the request's slot. Permissionless: the opening is the authorisation. Pays the fee to the oracle.
/// Needs the hash of the slot the request landed in, so it works from the next slot until that
/// hash leaves SlotHashes (512 slots).
fn fulfill(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [oracle, request, slot_hashes, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let request_address = *request.address().as_array();
    let fee;
    {
        // SAFETY: the only view of the request; dropped before lamports move.
        let q: &mut Request = unsafe { view(request, &REQUEST_DISC)? };
        if &q.oracle != oracle.address().as_array() {
            return Err(Error::WrongAccount.into());
        }
        if q.status != STATUS_PENDING {
            return Err(Error::NotPending.into());
        }
        // from_account_view checks the sysvar's address.
        let hashes = SlotHashes::from_account_view(slot_hashes)?;
        let slot_hash: [u8; 32] = *hashes.get_hash(u64_of(&q.requested_at)).ok_or(Error::SlotHashUnavailable)?;
        drop(hashes);
        q.slot_hash = slot_hash;
        let output = vrf::verify(
            |parts| solana_sha256_hasher::hashv(parts).to_bytes(),
            &q.salt,
            &q.root,
            u32_of(&q.vrf_slot),
            data,
            &message(&request_address, &slot_hash),
        )
        .ok_or(Error::InvalidProof)?;
        q.randomness = output;
        q.status = STATUS_FULFILLED;
        fee = u64_of(&q.fee);
        let penalty = u64_of(&q.penalty);
        // SAFETY: the only view of the oracle.
        let o: &mut Oracle = unsafe { view(oracle, &ORACLE_DISC)? };
        o.locked = sub(u64_of(&o.locked), penalty)?.to_le_bytes();
        o.pending_count = sub(u64_of(&o.pending_count), 1)?.to_le_bytes();
        o.total_fulfilled = add(u64_of(&o.total_fulfilled), 1)?.to_le_bytes();
    }
    pay(request, oracle, fee)
}

/// The VRF message of a request: `MESSAGE_TAG || program id || request address || slot hash` (121 bytes).
pub fn message(request: &[u8; 32], slot_hash: &[u8; 32]) -> [u8; 121] {
    let mut m = [0u8; 121];
    m[..25].copy_from_slice(MESSAGE_TAG);
    m[25..57].copy_from_slice(ID.as_ref());
    m[57..89].copy_from_slice(request);
    m[89..].copy_from_slice(slot_hash);
    m
}

/// Accounts: request (writable), callback program, identity PDA ["identity", requester], then the callback's
/// accounts in the order the request listed them. Permissionless, runs once, after fulfilment.
/// CPI data: callback data prefix || requester (32) || request (32) || randomness (32).
/// The identity PDA is derived from the requester and signs the call. A consumer checks that the
/// signer is the identity of its own requester PDA. Since the identity is per requester, a callback
/// program cannot forward it to make another consumer accept forged randomness.
fn callback(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [request, program, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (identity, cb_views) = rest.split_first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    let requester: [u8; 32] = {
        // SAFETY: short-lived view, dropped at the end of this block.
        let q: &mut Request = unsafe { view(request, &REQUEST_DISC)? };
        q.requester
    };
    let (identity_address, identity_bump) =
        Address::derive_program_address(&[IDENTITY_SEED, &requester], &ID).ok_or(ProgramError::InvalidSeeds)?;
    if &identity_address != identity.address() {
        return Err(Error::WrongPda.into());
    }
    if !program.executable() {
        return Err(Error::CallbackMismatch.into());
    }
    let request_address = *request.address().as_array();
    let mut cpi_data = [0u8; MAX_CALLBACK_DATA + 96];
    let mut metas: [MaybeUninit<InstructionAccount>; MAX_CALLBACK_ACCOUNTS + 1] =
        [const { MaybeUninit::uninit() }; MAX_CALLBACK_ACCOUNTS + 1];
    let (data_len, n) = {
        // SAFETY: the only view of the request; dropped before the CPI.
        let q: &mut Request = unsafe { view(request, &REQUEST_DISC)? };
        if q.status != STATUS_FULFILLED || q.callback_state != CALLBACK_WAITING {
            return Err(Error::NoCallback.into());
        }
        if &q.callback_program != program.address().as_array() {
            return Err(Error::CallbackMismatch.into());
        }
        let n = q.callback_accounts_len as usize;
        if cb_views.len() != n {
            return Err(Error::CallbackMismatch.into());
        }
        metas[0].write(InstructionAccount::new(identity.address(), false, true));
        for i in 0..n {
            let entry = &q.callback_accounts[i];
            if &entry[..32] != cb_views[i].address().as_array() {
                return Err(Error::CallbackMismatch.into());
            }
            metas[i + 1].write(InstructionAccount::new(cb_views[i].address(), entry[32] == 1, false));
        }
        let d = q.callback_data_len as usize;
        cpi_data[..d].copy_from_slice(&q.callback_data[..d]);
        cpi_data[d..d + 32].copy_from_slice(&q.requester);
        cpi_data[d + 32..d + 64].copy_from_slice(&request_address);
        cpi_data[d + 64..d + 96].copy_from_slice(&q.randomness);
        // Marked done before the call, so a re-entrant callback finds nothing to run.
        q.callback_state = CALLBACK_DONE;
        (d + 96, n)
    };
    // SAFETY: entries 0..=n were written above.
    let metas: &[InstructionAccount] = unsafe { core::slice::from_raw_parts(metas.as_ptr().cast(), n + 1) };
    let instruction = InstructionView { program_id: program.address(), accounts: metas, data: &cpi_data[..data_len] };
    let bump = [identity_bump];
    let seeds = [Seed::from(IDENTITY_SEED), Seed::from(&requester), Seed::from(&bump)];
    invoke_signed_with_bounds::<{ MAX_CALLBACK_ACCOUNTS + 1 }, AccountView>(&instruction, &rest[..n + 1], &[Signer::from(&seeds)])
}

/// Accounts: requester (signer, writable), oracle (writable), request (writable). No data.
/// After the deadline, a pending request is cancelled: the fee comes back and the oracle's
/// penalty is paid to the requester from its stake.
fn cancel(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [requester, oracle, request, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !requester.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let now = Clock::get()?.slot;
    let (fee, penalty) = {
        // SAFETY: single views, dropped before lamports move.
        let q: &mut Request = unsafe { view(request, &REQUEST_DISC)? };
        if &q.requester != requester.address().as_array() {
            return Err(Error::NotRequester.into());
        }
        if &q.oracle != oracle.address().as_array() {
            return Err(Error::WrongAccount.into());
        }
        if q.status != STATUS_PENDING {
            return Err(Error::NotPending.into());
        }
        if now <= u64_of(&q.deadline) {
            return Err(Error::TooEarly.into());
        }
        q.status = STATUS_CANCELLED;
        q.callback_state = CALLBACK_NONE;
        let (fee, penalty) = (u64_of(&q.fee), u64_of(&q.penalty));
        let o: &mut Oracle = unsafe { view(oracle, &ORACLE_DISC)? };
        o.locked = sub(u64_of(&o.locked), penalty)?.to_le_bytes();
        o.pending_count = sub(u64_of(&o.pending_count), 1)?.to_le_bytes();
        o.total_cancelled = add(u64_of(&o.total_cancelled), 1)?.to_le_bytes();
        (fee, penalty)
    };
    pay(request, requester, fee)?;
    pay(oracle, requester, penalty)
}

/// Accounts: requester (signer, writable), request (writable). No data.
/// Closes a fulfilled or cancelled request and returns its rent to the requester.
fn close(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [requester, request, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !requester.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    {
        // SAFETY: single view, dropped before the close.
        let q: &mut Request = unsafe { view(request, &REQUEST_DISC)? };
        if &q.requester != requester.address().as_array() {
            return Err(Error::NotRequester.into());
        }
        if q.status == STATUS_PENDING {
            return Err(Error::StillPending.into());
        }
    }
    let all = request.lamports();
    pay(request, requester, all)?;
    request.close()
}
