//! Complete binary Merkle trees and their authentication paths. Leaf indices are public.

use crate::hash;
use crate::node::{Lanes, Node, read_words, write_words};

/// A node of one tree, or of sixteen trees side by side.
pub trait Branch: Copy {
    fn parent(left: &Self, right: &Self) -> Self;
}

impl Branch for Node {
    fn parent(left: &Self, right: &Self) -> Self {
        hash::parent(left, right)
    }
}

impl Branch for Node<Lanes> {
    fn parent(left: &Self, right: &Self) -> Self {
        hash::parent_lanes(left, right)
    }
}

/// A tree with all of its nodes.
pub struct Tree<N = Node> {
    /// The levels in order, from the n leaves to the root. The children of node n + k are the
    /// nodes 2k and 2k + 1.
    nodes: Vec<N>,
}

impl<N: Branch> Tree<N> {
    pub fn new(leaves: Vec<N>) -> Self {
        debug_assert!(leaves.len().is_power_of_two());
        let mut nodes = leaves;
        let parents = nodes.len() - 1;
        nodes.reserve(parents);
        for k in 0..parents {
            let parent = N::parent(&nodes[2 * k], &nodes[2 * k + 1]);
            nodes.push(parent);
        }
        Self { nodes }
    }

    pub fn root(&self) -> N {
        self.nodes[self.nodes.len() - 1]
    }

    /// Appends the siblings on the way from a leaf to the root.
    pub fn append_siblings(&self, leaf: u32, siblings: &mut Vec<N>) {
        let root = self.nodes.len() - 1;
        let leaves = root / 2 + 1;
        siblings.reserve(leaves.ilog2() as usize);
        let mut at = leaf as usize;
        while at < root {
            siblings.push(self.nodes[at ^ 1]);
            at = leaves + at / 2;
        }
    }
}

/// The siblings on the way from a leaf to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path(pub Vec<Node>);

impl Path {
    /// Decodes a path that starts at `at`. The caller has already checked the length.
    pub fn read(bytes: &[u8], at: usize, height: usize) -> Self {
        let mut siblings = Vec::with_capacity(height);
        for level in 0..height {
            siblings.push(Node(read_words(bytes, at + Node::BYTES * level)));
        }
        Self(siblings)
    }

    pub fn write(&self, bytes: &mut [u8], at: usize) {
        for level in 0..self.0.len() {
            write_words(bytes, at + Node::BYTES * level, &self.0[level].0);
        }
    }

    pub fn height(&self) -> usize {
        self.0.len()
    }

    /// The root that this path implies if `leaf` is at `index`.
    pub fn climb(&self, index: u32, leaf: Node) -> Node {
        let (mut node, mut index) = (leaf, index);
        for level in 0..self.0.len() {
            node = if index % 2 == 0 {
                hash::parent(&node, &self.0[level])
            } else {
                hash::parent(&self.0[level], &node)
            };
            index /= 2;
        }
        node
    }
}
