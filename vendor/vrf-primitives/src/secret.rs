//! Erasure of secrets.

use std::hint::black_box;

/// Overwrites values that are about to be dropped.
///
/// [`black_box`] keeps the optimiser from removing the writes. It does so with today's LLVM backend, but the language
/// does not promise it.
pub fn erase<T: Copy + Default>(values: &mut [T]) {
    values.fill(T::default());
    black_box(&*values);
}

#[cfg(test)]
mod tests {
    #[test]
    fn erase_overwrites_every_value() {
        let mut values = [u64::MAX; 5];
        super::erase(&mut values);
        assert_eq!(values, [0; 5]);
    }
}
