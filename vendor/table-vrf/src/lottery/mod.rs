//! The spend-on-win lottery (section 3), which spends a secret for each win and not for each slot.
//!
//! The slots are cut into *windows*, and each window has m consecutive positions of one chain. An
//! *epoch* is a run of slots that share a beacon. A window's *schedule* starts at its first slot
//! and position, and repeats these steps, where p is the *cap* on the rate of winning.
//!
//! 1. Read the position's output on (account, epoch, beacon) as a fraction u, and skip a *gap* of
//!    ⌊ln u / ln(1 − p)⌋ slots.
//! 2. If that leaves the epoch, go to the start of the next epoch, and keep the position.
//! 3. Otherwise this slot is a [`Candidate`], whose value is p times a second such fraction. Move
//!    on by one slot and one position.
//!
//! A candidate wins if its value is below the owner's [`Rate`]. Its [`Ticket`] opens its position,
//! and so all earlier ones, from which a stateless verifier replays the schedule.
//!
//! The protocol must register the key, its [`Terms`] and its [`Account`] before the beacons, and
//! must supply authentic [`Beacons`].
//!
//! ```
//! use table_vrf::Seed;
//! use table_vrf::lottery::{Account, Beacons, Rate, SecretKey, Terms};
//!
//! # let (random_bytes, account, epochs) = ([7; 32], Account([1; 32]), [[2; 32]]);
//! let mut key = SecretKey::generate(Seed::from_bytes(&random_bytes), Terms::ONE_BEACON, account);
//! let public_key = key.public_key();
//!
//! let beacons = Beacons::starting_at(0, &epochs);
//! let rate = Rate::new(1, 2000)?;
//! while let Some(candidate) = key.next_candidate(beacons)? {
//!     if let Some((output, ticket)) = candidate.claim(rate)? {
//!         assert_eq!(public_key.verify(candidate.slot(), rate, beacons, &ticket)?, output);
//!     }
//! }
//! # Ok::<(), table_vrf::Error>(())
//! ```

mod draw;
mod fraction;
mod gap;
mod lookahead;
mod owner;
mod schedule;
mod terms;
mod verifier;

pub use draw::{Account, Beacons};
pub use owner::{Candidate, SecretKey};
pub use terms::{Rate, Shape, Terms};
pub use verifier::{PublicKey, Ticket};
