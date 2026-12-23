//! A processor setting for calls on secrets.
//!
//! On some Intel cores, the time of a vector multiplication depends on its operands unless all exception flags of the
//! register MXCSR are set. Compilers make such instructions from plain loops.

/// `set_flags!();` sets the flags from this statement to the end of its block. It comes first in a call on secrets.
#[cfg(not(lean))]
#[macro_export]
macro_rules! set_flags {
    () => {
        let _flags = $crate::mxcsr::Flags::set();
    };
}

/// The translation to Lean reads nothing here.
#[cfg(lean)]
#[macro_export]
macro_rules! set_flags {
    () => {};
}

/// Holds the caller's MXCSR, and restores it when dropped. On other architectures it does nothing.
pub struct Flags {
    #[cfg(target_arch = "x86_64")]
    saved: u32,
}

#[cfg(not(target_arch = "x86_64"))]
impl Flags {
    /// Does nothing.
    pub fn set() -> Self {
        Self {}
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod x86 {
    use std::arch::asm;

    use super::Flags;

    impl Flags {
        /// Loads 0x1fbf, the value that Intel advises, and then waits at a fence.
        #[inline(always)]
        pub fn set() -> Self {
            let mut saved = 0;
            // SAFETY: both addresses hold a u32, and the new value has the control bits that Rust expects.
            unsafe {
                asm!("stmxcsr [{}]; ldmxcsr [{}]; lfence", in(reg) &mut saved, in(reg) &0x1fbf_u32, options(nostack))
            };
            Self { saved }
        }
    }

    impl Drop for Flags {
        #[inline(always)]
        fn drop(&mut self) {
            // SAFETY: this is the caller's value.
            unsafe { asm!("lfence; ldmxcsr [{}]", in(reg) &self.saved, options(nostack)) };
        }
    }

    #[test]
    fn flags_are_set_and_restored() {
        let inside = || {
            set_flags!();
            Flags::set().saved
        };
        let before = Flags::set().saved;
        assert_ne!(before, 0x1fbf);
        assert_eq!(inside(), 0x1fbf);
        assert_eq!(Flags::set().saved, before);
        let unwound = std::panic::catch_unwind(|| {
            set_flags!();
            std::panic::resume_unwind(Box::new(()));
        });
        assert!(unwound.is_err());
        assert_eq!(Flags::set().saved, before);
    }
}
