//! The form an EC public key prefers its point to be written in.

/// Which of SEC 1 Section 2.3.3's two encodings of a point an EC public key is to be written
/// as, where an encoding can carry either. The key carries the preference and does nothing
/// with it: its own encoding is the uncompressed point whatever this says, and both forms are
/// read. It is read by what writes the key into a structure that has the choice,
/// `bouncycastle-pkix`'s `SubjectPublicKeyInfo`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PointFormat {
    /// `04 || X || Y`, which every reader takes. What a key prefers until it is told
    /// otherwise, whichever form it was read from.
    #[default]
    Uncompressed,
    /// `02 || X` or `03 || X`, by the parity of `Y`. A reader has to compute a square root
    /// to use it, and some do not.
    Compressed,
}
