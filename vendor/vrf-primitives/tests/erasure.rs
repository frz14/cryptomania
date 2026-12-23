//! In a release build, the optimiser must not remove the writes of `erase` to a value that is not read again.
//! The test reads the memory of the process, as Linux shows it.

use std::fs::File;
use std::hint::black_box;
use std::os::unix::fs::FileExt;

#[inline(never)]
fn erased_on_the_stack() -> u64 {
    let mut values = [u64::MAX; 4096];
    let at = black_box(values.as_mut_ptr()) as u64;
    vrf_primitives::secret::erase(&mut values);
    at
}

#[test]
fn the_writes_are_kept() {
    let (memory, mut left) = (File::open("/proc/self/mem").unwrap(), [1; 1024]);
    memory.read_exact_at(&mut left, erased_on_the_stack()).unwrap();
    assert_eq!(left, [0; 1024]);
}
