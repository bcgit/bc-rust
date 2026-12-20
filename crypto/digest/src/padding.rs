//! Explicit zero bytes for the state structs. A struct's padding is not written when the struct
//! is made, so it holds what its memory held before, and every copy and move carries it along.
//! The structs that hold a state therefore have none: a zeroed field stands where the layout
//! would have padding, and each struct asserts that its size is the sum of its fields' sizes,
//! every field named.

/// The number of bytes that fill `len` out to a multiple of `align`: the padding a struct of
/// that alignment would have after `len` bytes of fields. A pad of this length makes the struct
/// no larger than its layout without the pad.
pub(crate) const fn fill(len: usize, align: usize) -> usize {
    (align - len % align) % align
}

/// The alignment of the 64-bit words and counts the states hold, and so of their structs: eight
/// bytes on most targets, four on some 32-bit ones.
pub(crate) const WORD_ALIGN: usize = align_of::<u64>();

/// What fills a `usize` out to [`WORD_ALIGN`]: four bytes on a 32-bit target that aligns a
/// `u64` to eight, nothing elsewhere.
pub(crate) type UsizePad = [u8; fill(size_of::<usize>(), WORD_ALIGN)];

/// A zeroed [`UsizePad`].
pub(crate) const USIZE_PAD: UsizePad = [0; fill(size_of::<usize>(), WORD_ALIGN)];

/// A value with the zero bytes that fill it out, as one `Copy` field. The sponges keep their
/// last small field in one: a struct with a pad field of its own beside the sponge is cloned
/// through a temporary, which leaves a second copy of the sponge on the stack, and one whose
/// small fields are all `Copy` is cloned in place.
#[derive(Clone, Copy)]
pub(crate) struct Padded<T: Copy, const N: usize> {
    pub(crate) value: T,
    _pad: [u8; N],
}

impl<T: Copy, const N: usize> Padded<T, N> {
    /// Evaluated beside each use, at module level: a struct's own assertion counts this type's
    /// size whole, and where the assertion is only referred to from `new`, `cargo check` does
    /// not evaluate it.
    pub(crate) const NO_PADDING: () =
        assert!(size_of::<Self>() == size_of::<T>() + N, "Padded has padding");

    pub(crate) const fn new(value: T) -> Self {
        const { Self::NO_PADDING };
        Self { value, _pad: [0; N] }
    }
}

/// The size of the field `_` borrows from an `S`. A struct's assertion sums one call for each of
/// its fields, so that a field left out, a pad removed and a pad too short each fail to compile.
pub(crate) const fn field<S, T>(_: fn(&S) -> &T) -> usize {
    size_of::<T>()
}
