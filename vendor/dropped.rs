//! What a drop leaves in memory, for the crates' tests. It reads the memory of the process, as Linux shows it.

use std::fs::File;
use std::hint::black_box;
#[cfg(unix)]
use std::os::unix::fs::FileExt;

/// Drops the value where it lies, and gives the bytes of a part before and after. Of a part that lies on the heap by
/// itself, the ends are left out, since the allocator writes there.
pub fn bytes<T, U>(value: T, part: impl Fn(&T) -> &[U]) -> [Vec<u8>; 2] {
    let mut place = vec![value];
    let mut at = part(&place[0]).as_ptr() as usize;
    let mut length = size_of_val(part(&place[0]));
    if at.wrapping_sub(place.as_ptr() as usize) >= size_of::<T>() {
        (at, length) = (at + 32, length - 40);
    }
    #[cfg(not(unix))]
    unimplemented!("reads /proc/self/mem, Linux only");
    #[cfg(unix)]
    let memory = File::open("/proc/self/mem").unwrap();
    let [mut before, mut after] = [vec![0; length], vec![0; length]];
    black_box(&mut place);
    #[cfg(unix)]
    memory.read_exact_at(&mut before, at as u64).unwrap();
    place.clear();
    #[cfg(unix)]
    memory.read_exact_at(&mut after, at as u64).unwrap();
    [before, after]
}

/// Whether the drop turns the part to zeros.
pub fn zero<T, U>(value: T, part: impl Fn(&T) -> &[U]) -> bool {
    let [before, after] = bytes(value, part);
    before.iter().any(|&x| x != 0) && after.iter().all(|&x| x == 0)
}
