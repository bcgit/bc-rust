//! The working space a builder encodes into: the caller's slice, or a `Vec` of the
//! caller's that the builder lengthens as it needs.

use core::ops::{Deref, DerefMut};

/// `Debug` gives the length and none of the octets, which are what the builder was given, a key
/// or a shared secret among it, and whatever else the caller's buffer holds.
pub(crate) enum Scratch<'s> {
    Fixed(&'s mut [u8]),
    #[cfg(feature = "alloc")]
    Growing(&'s mut alloc::vec::Vec<u8>),
}

impl<'s> Scratch<'s> {
    /// Makes room for `more` octets after the first `used`, where the scratch can grow. A
    /// slice is left as it is, and the write that follows reports what it lacks.
    #[cfg_attr(
        not(feature = "alloc"),
        allow(clippy::unused_self, clippy::needless_pass_by_ref_mut)
    )]
    pub(crate) fn reserve(&mut self, used: usize, more: usize) {
        #[cfg(feature = "alloc")]
        if let Scratch::Growing(scratch) = self {
            let needed = used.saturating_add(more);
            if scratch.len() < needed {
                scratch.resize(needed, 0);
            }
        }
        #[cfg(not(feature = "alloc"))]
        let _ = (used, more);
    }

    /// The scratch, for what is borrowed from it to outlive the builder.
    pub(crate) fn into_slice(self) -> &'s mut [u8] {
        match self {
            Scratch::Fixed(scratch) => scratch,
            #[cfg(feature = "alloc")]
            Scratch::Growing(scratch) => scratch,
        }
    }
}

impl core::fmt::Debug for Scratch<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Scratch(<{} octets>)", self.len())
    }
}

impl Deref for Scratch<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Scratch::Fixed(scratch) => scratch,
            #[cfg(feature = "alloc")]
            Scratch::Growing(scratch) => scratch,
        }
    }
}

impl DerefMut for Scratch<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Scratch::Fixed(scratch) => scratch,
            #[cfg(feature = "alloc")]
            Scratch::Growing(scratch) => scratch,
        }
    }
}
