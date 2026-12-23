//! Helpers for programs that consume Cryptomania randomness. Framework-free: they work on bytes
//! and addresses, so they fit pinocchio, Anchor or plain `solana-program`.
//!
//! 1. Build the Request instruction data with [`request_data`] and CPI it into [`PROGRAM_ID`],
//!    with your own PDA as the requester. It must be a system-owned PDA that holds the rent of the
//!    request ([`REQUEST_LEN`] bytes) plus the oracle's fee.
//! 2. In your callback instruction, call [`check_callback`] with the first account and the data
//!    after your own prefix. It returns the randomness only if the identity of *your* requester
//!    signed, which only Cryptomania can do, and only for requests your requester made.
#![no_std]

use solana_address::Address;

/// Cryptomania program id (devnet build).
pub const PROGRAM_ID: Address = solana_address::address!("CMAJcfq5BG2175jLtnQ5uFgvGNw9g1ahGss2teqSfdtK");
/// Size of a request account; your requester must fund its rent plus the oracle fee.
pub const REQUEST_LEN: usize = 656;
/// Offsets of the fee, penalty and timeout (u64 LE) in an oracle account.
pub const ORACLE_FEE_OFFSET: usize = 152;
pub const ORACLE_PENALTY_OFFSET: usize = 160;
pub const ORACLE_TIMEOUT_OFFSET: usize = 168;
/// Offset of the deadline (u64 LE) and status (u8) in a request account.
pub const REQUEST_DEADLINE_OFFSET: usize = 184;
pub const REQUEST_STATUS_OFFSET: usize = 156;
pub const MAX_CALLBACK_ACCOUNTS: usize = 10;
pub const MAX_CALLBACK_DATA: usize = 32;
/// Longest Request instruction data: 1 + 32 + 24 + 1 + 32 + 1 + 32 + 1 + 10 * 33.
pub const MAX_REQUEST_DATA: usize = 454;

/// The worst terms a requester accepts. The request fails (6015) if the oracle's live terms are worse.
pub struct Bounds {
    pub max_fee: u64,
    pub min_penalty: u64,
    pub max_timeout: u64,
}

/// A callback target: your program, the data prefix it will receive (e.g. its discriminator), and
/// the accounts it needs, each with its writable flag.
pub struct Callback<'a> {
    pub program: &'a Address,
    pub data: &'a [u8],
    pub accounts: &'a [(&'a Address, bool)],
}

/// Writes the Request instruction data into `out` and returns its length.
/// Returns `None` if the callback is too large.
pub fn request_data(seed: &[u8; 32], bounds: &Bounds, callback: Option<&Callback>, out: &mut [u8; MAX_REQUEST_DATA]) -> Option<usize> {
    out[0] = 4;
    out[1..33].copy_from_slice(seed);
    out[33..41].copy_from_slice(&bounds.max_fee.to_le_bytes());
    out[41..49].copy_from_slice(&bounds.min_penalty.to_le_bytes());
    out[49..57].copy_from_slice(&bounds.max_timeout.to_le_bytes());
    let Some(cb) = callback else {
        out[57] = 0;
        return Some(58);
    };
    if cb.data.len() > MAX_CALLBACK_DATA || cb.accounts.len() > MAX_CALLBACK_ACCOUNTS {
        return None;
    }
    out[57] = 1;
    out[58..90].copy_from_slice(cb.program.as_ref());
    out[90] = cb.data.len() as u8;
    let mut at = 91;
    out[at..at + cb.data.len()].copy_from_slice(cb.data);
    at += cb.data.len();
    out[at] = cb.accounts.len() as u8;
    at += 1;
    for (address, writable) in cb.accounts {
        out[at..at + 32].copy_from_slice(address.as_ref());
        out[at + 32] = *writable as u8;
        at += 33;
    }
    Some(at)
}

/// The oracle account address of an authority.
pub fn oracle_address(authority: &Address) -> Option<Address> {
    Address::derive_program_address(&[b"oracle", authority.as_ref()], &PROGRAM_ID).map(|(a, _)| a)
}

/// The request account address for (oracle, requester, seed).
pub fn request_address(oracle: &Address, requester: &Address, seed: &[u8; 32]) -> Option<Address> {
    Address::derive_program_address(&[b"request", oracle.as_ref(), requester.as_ref(), seed], &PROGRAM_ID).map(|(a, _)| a)
}

/// The identity PDA that signs callbacks for requests made by `requester`.
pub fn identity(requester: &Address) -> Option<Address> {
    Address::derive_program_address(&[b"identity", requester.as_ref()], &PROGRAM_ID).map(|(a, _)| a)
}

/// What a genuine callback carries.
pub struct Randomness {
    pub request: [u8; 32],
    pub value: [u8; 32],
}

/// Checks a callback: `signer` is the first account's (address, is_signer), `data` is the
/// callback data after your own prefix (requester 32 || request 32 || randomness 32), and
/// `my_requester` is your requester PDA. Returns the randomness only if the signer is the identity
/// of your own requester. Also check that `request` is the one you stored when you asked.
pub fn check_callback(signer: (&Address, bool), data: &[u8], my_requester: &Address) -> Option<Randomness> {
    let (address, is_signer) = signer;
    if !is_signer || identity(my_requester).as_ref() != Some(address) || data.len() != 96 || &data[..32] != my_requester.as_ref() {
        return None;
    }
    Some(Randomness { request: data[32..64].try_into().unwrap(), value: data[64..96].try_into().unwrap() })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn request_data_matches_the_documented_layout() {
        let (program, flip) = (Address::new_from_array([7; 32]), Address::new_from_array([9; 32]));
        let accounts = [(&flip, true)];
        let cb = Callback { program: &program, data: &[1], accounts: &accounts };
        let b = Bounds { max_fee: 1, min_penalty: 2, max_timeout: 3 };
        let mut out = [0u8; MAX_REQUEST_DATA];
        let n = request_data(&[3; 32], &b, Some(&cb), &mut out).unwrap();
        let mut expected = vec![4u8];
        expected.extend_from_slice(&[3; 32]);
        for v in [1u64, 2, 3] {
            expected.extend_from_slice(&v.to_le_bytes());
        }
        expected.push(1);
        expected.extend_from_slice(&[7; 32]);
        expected.extend_from_slice(&[1, 1, 1]);
        expected.extend_from_slice(&[9; 32]);
        expected.push(1);
        assert_eq!(&out[..n], &expected[..]);
        assert_eq!(request_data(&[3; 32], &b, None, &mut out), Some(58));
        let too_many = [(&flip, false); 11];
        let cb = Callback { program: &program, data: &[], accounts: &too_many };
        assert!(request_data(&[0; 32], &b, Some(&cb), &mut out).is_none());
        let max = [(&flip, false); 10];
        let cb = Callback { program: &program, data: &[0; 32], accounts: &max };
        assert_eq!(request_data(&[0; 32], &b, Some(&cb), &mut out), Some(MAX_REQUEST_DATA));
    }

    #[test]
    fn callbacks_are_checked() {
        let me = Address::new_from_array([5; 32]);
        let id = identity(&me).unwrap();
        let mut data = [0u8; 96];
        data[..32].copy_from_slice(me.as_ref());
        data[64..].copy_from_slice(&[8; 32]);
        assert_eq!(check_callback((&id, true), &data, &me).unwrap().value, [8; 32]);
        assert!(check_callback((&id, false), &data, &me).is_none(), "not signed");
        assert!(check_callback((&me, true), &data, &me).is_none(), "wrong signer");
        let other = Address::new_from_array([6; 32]);
        assert!(check_callback((&id, true), &data, &other).is_none(), "someone else's request");
        // The forwarding attack: another requester's identity, with our requester in the data.
        assert!(check_callback((&identity(&other).unwrap(), true), &data, &me).is_none());
        assert!(check_callback((&id, true), &data[..95], &me).is_none());
    }
}
