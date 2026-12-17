//! The form an ML-DSA or ML-KEM private key prefers to be stored in.

/// Which of its two representations an ML-DSA or ML-KEM private key is to be written as,
/// where an encoding can carry either or both: the seed the key was generated from (FIPS 204
/// Algorithm 6's ξ, FIPS 203 Algorithm 16's `d` and `z`) and the expanded key (`skEncode`'s
/// output, the decapsulation key). The key carries the preference and does nothing with it:
/// its own encoding is the expanded key whatever this says. It is read by what writes the
/// key into a structure that has the choice, `bouncycastle-pkix`'s `PrivateKeyInfo`.
///
/// A key that holds its seed prefers [`Both`](Self::Both) until told otherwise, and a key
/// that does not, one decoded from an expanded key, can only be
/// [`ExpandedKey`](Self::ExpandedKey).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PreferredKeyFormat {
    /// The seed and the expanded key, which a reader of either can use.
    #[default]
    Both,
    /// The seed alone, the most compact form. A reader that takes only an expanded key
    /// cannot use it.
    SeedOnly,
    /// The expanded key alone. The seed is not in it and cannot be had back from it.
    ExpandedKey,
}
