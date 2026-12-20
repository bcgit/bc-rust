//! Explicit zero bytes for the Ascon structs. A struct's padding is not written when the struct
//! is made, so it holds what its memory held before, and every copy and move carries it along.
//! The structs that hold a state or a key have a zeroed field where the layout would have
//! padding, and each asserts that its size is the sum of its fields' sizes.

/// The number of bytes that fill `len` out to a multiple of `align`.
pub(in crate::ascon) const fn fill(len: usize, align: usize) -> usize {
    (align - len % align) % align
}

/// The size of the field `_` borrows from an `S`, for an assertion that names every field.
// rustc 1.88 does not count a call from a `const _` item as a use.
#[allow(dead_code)]
pub(in crate::ascon) const fn field<S, T>(_: fn(&S) -> &T) -> usize {
    size_of::<T>()
}
