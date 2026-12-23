use pinocchio::error::ProgramError;

/// Custom errors, returned as `ProgramError::Custom(6000 + n)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Error {
    WrongAccount = 6000,
    NotAuthority = 6001,
    BadTerms = 6002,
    KeyExhausted = 6003,
    InsufficientStake = 6004,
    NotPending = 6005,
    InvalidProof = 6006,
    TooEarly = 6007,
    StillPending = 6008,
    NoCallback = 6009,
    CallbackMismatch = 6010,
    BadCallback = 6011,
    NotRequester = 6012,
    BelowLocked = 6013,
    WrongPda = 6014,
    TermsChanged = 6015,
    SlotHashUnavailable = 6016,
    KeyReused = 6017,
    AccountInUse = 6018,
}

impl From<Error> for ProgramError {
    fn from(e: Error) -> Self {
        ProgramError::Custom(e as u32)
    }
}
