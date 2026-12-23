//! What the lottery's random draws read: an account and the beacons. The draws are outputs of the
//! underlying chain tree, and [`hash`](crate::hash) gives their message.

use crate::Error;
use crate::node::Node;

/// The account that registered a key. Hashing it stops accounts that share a key winning together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account(pub [u8; 32]);

impl Account {
    pub(super) fn node(&self) -> Node {
        Node::from_bytes(&self.0)
    }
}

/// The beacons of consecutive epochs.
///
/// They **must be authentic**, including the earlier ones of a window. An owner who supplies those
/// wins about m times as often.
#[derive(Clone, Copy, Debug)]
pub struct Beacons<'a> {
    first_epoch: u32,
    values: &'a [[u8; 32]],
}

impl<'a> Beacons<'a> {
    /// Declares that `values[i]` is the beacon of epoch `first_epoch + i`.
    pub fn starting_at(first_epoch: u32, values: &'a [[u8; 32]]) -> Self {
        Self {
            first_epoch,
            values,
        }
    }

    pub(super) fn get(self, epoch: u32) -> Result<Node, Error> {
        if epoch < self.first_epoch || self.end_before(epoch) {
            return Err(Error::MissingBeacon);
        }
        let index = (epoch - self.first_epoch) as usize;
        Ok(Node::from_bytes(&self.values[index]))
    }

    pub(super) fn end_before(self, epoch: u32) -> bool {
        epoch >= self.first_epoch && (epoch - self.first_epoch) as usize >= self.values.len()
    }
}
