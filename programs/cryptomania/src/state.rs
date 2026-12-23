//! Account layouts. Every field is a byte array, so the structs have alignment 1 and any account
//! buffer of the right length can be viewed as one. Integers are little-endian.

use pinocchio::{error::ProgramError, AccountView};

use crate::error::Error;

pub const ORACLE_DISC: [u8; 8] = *b"CMORACLE";
pub const REQUEST_DISC: [u8; 8] = *b"CMREQST2";

pub const ORACLE_SEED: &[u8] = b"oracle";
pub const REQUEST_SEED: &[u8] = b"request";
pub const IDENTITY_SEED: &[u8] = b"identity";

/// Most accounts a callback may list.
pub const MAX_CALLBACK_ACCOUNTS: usize = 10;
/// Most bytes of a callback's data prefix (e.g. the consumer's instruction discriminator).
pub const MAX_CALLBACK_DATA: usize = 32;

pub const STATUS_PENDING: u8 = 0;
pub const STATUS_FULFILLED: u8 = 1;
pub const STATUS_CANCELLED: u8 = 2;

pub const CALLBACK_NONE: u8 = 0;
pub const CALLBACK_WAITING: u8 = 1;
pub const CALLBACK_DONE: u8 = 2;

#[repr(C)]
pub struct Oracle {
    pub disc: [u8; 8],
    /// May rotate keys, change terms and withdraw above the locked amount.
    pub authority: [u8; 32],
    /// The key that new requests are assigned to.
    pub salt: [u8; 16],
    pub root: [u8; 32],
    /// Next unused slot of the current key. A slot serves exactly one request.
    pub next_slot: [u8; 4],
    /// How many keys this oracle has activated, counting the first.
    pub key_count: [u8; 4],
    /// A key that becomes current at `pending_activation` (slot). Zero activation: none.
    pub pending_salt: [u8; 16],
    pub pending_root: [u8; 32],
    pub pending_activation: [u8; 8],
    /// Terms for new requests.
    pub fee: [u8; 8],
    pub penalty: [u8; 8],
    pub timeout: [u8; 8],
    /// Sum of the penalties of pending requests. Withdrawals never go below rent + locked.
    pub locked: [u8; 8],
    pub pending_count: [u8; 8],
    pub total_requests: [u8; 8],
    pub total_fulfilled: [u8; 8],
    pub total_cancelled: [u8; 8],
    pub bump: u8,
    pub _pad: [u8; 7],
}

#[repr(C)]
pub struct Request {
    pub disc: [u8; 8],
    pub oracle: [u8; 32],
    pub requester: [u8; 32],
    pub seed: [u8; 32],
    /// The oracle's key when the request was made; it is fulfilled under this key.
    pub salt: [u8; 16],
    pub root: [u8; 32],
    pub vrf_slot: [u8; 4],
    pub status: u8,
    pub callback_state: u8,
    pub callback_accounts_len: u8,
    pub callback_data_len: u8,
    pub requested_at: [u8; 8],
    /// Held in this account until fulfilment, then paid to the oracle; refunded on cancel.
    pub fee: [u8; 8],
    /// Paid from the oracle's stake to the requester on cancel.
    pub penalty: [u8; 8],
    /// After this slot the requester may cancel, if the request is still pending.
    pub deadline: [u8; 8],
    pub randomness: [u8; 32],
    pub callback_program: [u8; 32],
    pub callback_data: [u8; MAX_CALLBACK_DATA],
    /// Per account: address (32) then writable flag (1).
    pub callback_accounts: [[u8; 33]; MAX_CALLBACK_ACCOUNTS],
    pub bump: u8,
    pub _pad: [u8; 5],
    /// Hash of the slot the request landed in, read by Fulfill and mixed into the VRF message.
    /// Nobody, the oracle included, knows it when the request is sent.
    pub slot_hash: [u8; 32],
}

pub const ORACLE_LEN: usize = core::mem::size_of::<Oracle>();
pub const REQUEST_LEN: usize = core::mem::size_of::<Request>();
const _: () = assert!(ORACLE_LEN == 224);
const _: () = assert!(REQUEST_LEN == 656);
const _: () = assert!(core::mem::align_of::<Oracle>() == 1 && core::mem::align_of::<Request>() == 1);

pub fn u64_of(b: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*b)
}
pub fn u32_of(b: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*b)
}

/// Views an account owned by this program, with the given discriminator and length.
///
/// # Safety
/// The caller must not hold another view of the same account's data while this one is alive, and
/// must not pass the account to a CPI while the view is alive.
pub unsafe fn view<'a, T>(account: &'a mut AccountView, disc: &[u8; 8]) -> Result<&'a mut T, ProgramError> {
    if !account.owned_by(&crate::ID) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    if account.data_len() != core::mem::size_of::<T>() {
        return Err(Error::WrongAccount.into());
    }
    let data = account.borrow_unchecked_mut();
    if &data[..8] != disc {
        return Err(Error::WrongAccount.into());
    }
    Ok(&mut *(data.as_mut_ptr() as *mut T))
}
