//! Example consumer of Cryptomania randomness: a coin flip settled by callback.
//!
//! - `Flip` asks Cryptomania for randomness by CPI, with this program's `["requester"]` PDA as the
//!   requester, the flip account's address as the request seed, and a callback to `Settle`. The
//!   player names the worst fee and penalty they accept.
//! - `Settle` is the callback. It trusts the randomness only if the signer is Cryptomania's
//!   identity for *our* requester (see `cryptomania_sdk::check_callback`) and the request is the
//!   one this flip made.
//! - `Refund` cancels a request the oracle never fulfilled (after its deadline) and hands the fee,
//!   the oracle's penalty and all rent back to the player. `Close` returns the rent after a settle.
//!
//! The oracle is pinned at build time (`COINFLIP_ORACLE`), so a player cannot bring an oracle
//! whose key they hold. The pinned oracle must be run by someone independent of players and house.
#![cfg_attr(target_os = "solana", no_std)]

use cryptomania_sdk::{Bounds, Callback, PROGRAM_ID as CRYPTOMANIA_ID};
use pinocchio::{
    cpi::{invoke_signed, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

solana_address::declare_id!("FPr7VQyBeR9FwbXbZZNJhe9xjvgdLCKazk3oH9JoVBwx");

/// The only oracle this game accepts. Default: the hosted devnet oracle, 3EXvrzFV…BbkPp.
pub const ORACLE: Address = Address::from_str_const(match option_env!("COINFLIP_ORACLE") {
    Some(a) => a,
    None => "3EXvrzFVLn3sxAYMYLZUvF3xWfCKGenc36YV4HaBbkPp",
});

const FLIP_DISC: [u8; 8] = *b"CFFLIP02";
/// disc 8, player 32, request 32, randomness 32, guess 1, state 1, pad 6.
const FLIP_LEN: usize = 112;
const STATE_WAITING: u8 = 0;
const STATE_VOID: u8 = 3;

program_entrypoint!(process_instruction);
nostd_panic_handler!();
no_allocator!();

fn process_instruction(_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    match data.split_first() {
        Some((0, rest)) => flip(accounts, rest),
        Some((1, rest)) => settle(accounts, rest),
        Some((2, [])) => finish(accounts, true),
        Some((3, [])) => finish(accounts, false),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Creates a PDA, or adopts one someone pre-funded (a bare CreateAccount would fail for good).
fn create_or_adopt(payer: &AccountView, target: &AccountView, lamports: u64, space: usize, signers: &[Signer]) -> ProgramResult {
    let held = target.lamports();
    if held == 0 {
        return CreateAccount { from: payer, to: target, lamports, space: space as u64, owner: &ID }.invoke_signed(signers);
    }
    if !target.owned_by(&pinocchio_system::ID) || target.data_len() != 0 {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    if held < lamports {
        Transfer { from: payer, to: target, lamports: lamports - held }.invoke()?;
    }
    Allocate { account: target, space: space as u64 }.invoke_signed(signers)?;
    Assign { account: target, owner: &ID }.invoke_signed(signers)
}

fn requester_pda() -> Result<(Address, u8), ProgramError> {
    Address::derive_program_address(&[b"requester"], &ID).ok_or(ProgramError::InvalidSeeds)
}

fn read_u64(account: &AccountView, offset: usize) -> Result<u64, ProgramError> {
    // SAFETY: a short read of an account no other borrow is alive on.
    let d = unsafe { account.borrow_unchecked() };
    Ok(u64::from_le_bytes(d.get(offset..offset + 8).ok_or(ProgramError::InvalidAccountData)?.try_into().unwrap()))
}

/// Accounts: player (s,w), flip PDA ["flip", player, seed] (w), requester PDA (w), oracle (w),
/// request (w), system program, Cryptomania program.
/// Data: seed (32), guess (0/1), max_fee (u64), min_penalty (u64).
fn flip(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [player, flip, requester, oracle, request, system, _cryptomania, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !player.is_signer() || data.len() != 49 || data[32] > 1 {
        return Err(ProgramError::InvalidArgument);
    }
    let seed: [u8; 32] = data[..32].try_into().unwrap();
    let guess = data[32];
    let max_fee = u64::from_le_bytes(data[33..41].try_into().unwrap());
    let min_penalty = u64::from_le_bytes(data[41..49].try_into().unwrap());

    let (flip_address, flip_bump) =
        Address::derive_program_address(&[b"flip", player.address().as_ref(), &seed], &ID).ok_or(ProgramError::InvalidSeeds)?;
    let (requester_address, requester_bump) = requester_pda()?;
    if &flip_address != flip.address() || &requester_address != requester.address() || oracle.address() != &ORACLE {
        return Err(ProgramError::InvalidSeeds);
    }

    let rent = Rent::get()?;
    let fb = [flip_bump];
    let flip_seeds = [Seed::from(b"flip"), Seed::from(player.address().as_ref()), Seed::from(&seed), Seed::from(&fb)];
    create_or_adopt(player, flip, rent.try_minimum_balance(FLIP_LEN)?, FLIP_LEN, &[Signer::from(&flip_seeds)])?;

    // The player funds the request: its rent plus the fee (Cryptomania refuses a fee above max_fee).
    let fee = read_u64(oracle, cryptomania_sdk::ORACLE_FEE_OFFSET)?.min(max_fee);
    let need = rent.try_minimum_balance(cryptomania_sdk::REQUEST_LEN)?.checked_add(fee).ok_or(ProgramError::ArithmeticOverflow)?;
    Transfer { from: player, to: requester, lamports: need }.invoke()?;

    // The request seed is the flip's address: unique per flip, and nobody else's to choose.
    let flip_key = *flip.address();
    let cb_accounts = [(&flip_key, true)];
    let callback = Callback { program: &ID, data: &[1], accounts: &cb_accounts };
    let bounds = Bounds { max_fee, min_penalty, max_timeout: 400 };
    let mut ix_data = [0u8; cryptomania_sdk::MAX_REQUEST_DATA];
    let n = cryptomania_sdk::request_data(flip_key.as_array(), &bounds, Some(&callback), &mut ix_data)
        .ok_or(ProgramError::InvalidArgument)?;
    let metas = [
        InstructionAccount::new(requester.address(), true, true),
        InstructionAccount::new(oracle.address(), true, false),
        InstructionAccount::new(request.address(), true, false),
        InstructionAccount::new(&pinocchio_system::ID, false, false),
    ];
    let rb = [requester_bump];
    let requester_seeds = [Seed::from(b"requester"), Seed::from(&rb)];
    invoke_signed(
        &InstructionView { program_id: &CRYPTOMANIA_ID, accounts: &metas, data: &ix_data[..n] },
        &[&*requester, &*oracle, &*request, &*system],
        &[Signer::from(&requester_seeds)],
    )?;

    // SAFETY: we just created the flip account and hold no other borrow of it.
    let f = unsafe { flip.borrow_unchecked_mut() };
    f[..8].copy_from_slice(&FLIP_DISC);
    f[8..40].copy_from_slice(player.address().as_ref());
    f[40..72].copy_from_slice(request.address().as_ref());
    f[104] = guess;
    Ok(())
}

/// The callback. Accounts: Cryptomania identity for our requester (signer), flip (w).
/// Data: requester (32), request (32), randomness (32).
fn settle(accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [identity, flip, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (requester, _) = requester_pda()?;
    let got = cryptomania_sdk::check_callback((identity.address(), identity.is_signer()), data, &requester)
        .ok_or(ProgramError::MissingRequiredSignature)?;
    if !flip.owned_by(&ID) || flip.data_len() != FLIP_LEN {
        return Err(ProgramError::InvalidAccountOwner);
    }
    // SAFETY: the only borrow of the flip account.
    let f = unsafe { flip.borrow_unchecked_mut() };
    if f[..8] != FLIP_DISC || f[40..72] != got.request || f[105] != STATE_WAITING {
        return Err(ProgramError::InvalidAccountData);
    }
    f[72..104].copy_from_slice(&got.value);
    f[105] = if got.value[0] & 1 == f[104] { 1 } else { 2 }; // 1 won, 2 lost
    Ok(())
}

/// `Refund` (cancel = true) or `Close`. Accounts: player (s,w), flip (w), requester PDA (w),
/// oracle (w), request (w), Cryptomania program, system program.
/// Refund: the request is still pending past its deadline; Cryptomania refunds the fee plus the
/// oracle's penalty to our requester, and we pass everything on. Close: the flip is settled.
/// Either way the request and flip are closed and all their lamports go to the player.
fn finish(accounts: &mut [AccountView], cancel: bool) -> ProgramResult {
    let [player, flip, requester, oracle, request, _cryptomania, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (requester_address, requester_bump) = requester_pda()?;
    // No oracle pin here: Cryptomania's Cancel ties the request to its own oracle, and a pin would
    // strand pending flips if the game moves to a new oracle.
    if !player.is_signer() || &requester_address != requester.address() {
        return Err(ProgramError::InvalidArgument);
    }
    if !flip.owned_by(&ID) || flip.data_len() != FLIP_LEN {
        return Err(ProgramError::InvalidAccountOwner);
    }
    {
        // SAFETY: short-lived borrow, dropped before any CPI.
        let f = unsafe { flip.borrow_unchecked_mut() };
        if f[..8] != FLIP_DISC || f[8..40] != *player.address().as_array() || f[40..72] != *request.address().as_array() {
            return Err(ProgramError::InvalidAccountData);
        }
        let waiting = f[105] == STATE_WAITING;
        if cancel != waiting {
            return Err(ProgramError::InvalidAccountData);
        }
        if cancel {
            f[105] = STATE_VOID;
        }
    }

    let before = requester.lamports();
    let rb = [requester_bump];
    let requester_seeds = [Seed::from(b"requester"), Seed::from(&rb)];
    let signers = [Signer::from(&requester_seeds)];
    if cancel {
        let metas = [
            InstructionAccount::new(requester.address(), true, true),
            InstructionAccount::new(oracle.address(), true, false),
            InstructionAccount::new(request.address(), true, false),
        ];
        invoke_signed(
            &InstructionView { program_id: &CRYPTOMANIA_ID, accounts: &metas, data: &[7] },
            &[&*requester, &*oracle, &*request],
            &signers,
        )?;
    }
    let metas = [InstructionAccount::new(requester.address(), true, true), InstructionAccount::new(request.address(), true, false)];
    invoke_signed(
        &InstructionView { program_id: &CRYPTOMANIA_ID, accounts: &metas, data: &[8] },
        &[&*requester, &*request],
        &signers,
    )?;
    // Pass on exactly what Cryptomania paid our requester in this instruction.
    let gained = requester.lamports().checked_sub(before).ok_or(ProgramError::ArithmeticOverflow)?;
    Transfer { from: requester, to: player, lamports: gained }.invoke_signed(&signers)?;

    // Close the flip account to the player.
    let all = flip.lamports();
    flip.set_lamports(0);
    player.set_lamports(player.lamports().checked_add(all).ok_or(ProgramError::ArithmeticOverflow)?);
    flip.close()
}
