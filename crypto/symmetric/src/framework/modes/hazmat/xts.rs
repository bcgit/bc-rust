//! [`XTSPermutation`], the marker that says which permutations XTS is defined over.

/// Asserts that the implementing permutation is AES with a 128- or 256-bit key: NIST SP 800-38E
/// "approves the XTS-AES mode of the AES algorithm by reference to IEEE Std 1619-2007"
/// (Abstract), with key sizes of 256 bits for XTS-AES-128 and 512 bits for XTS-AES-256 (Sec 4),
/// and approves XTS for no other cipher. An [`XTSKey`](crate::modes::XTSKey) is made only over
/// a permutation that carries this marker, and in this crate those are AES-128 and AES-256.
///
/// # 🚨 Security Considerations 🚨
///
/// The marker is a claim the compiler cannot check, which is why it is under
/// [`hazmat`](crate::modes::hazmat). Implementing it for a permutation that is not AES-128 or
/// AES-256 builds a mode SP 800-38E does not approve; only an AES implementation should
/// implement it, for those two key lengths. An implementor gets the key as this crate makes
/// it: the stack wiped under its construction is sized for this crate's AES, and a state whose
/// alignment is 8 or more does not build ("XTSKey has padding").
pub trait XTSPermutation {}
