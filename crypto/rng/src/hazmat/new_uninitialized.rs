//! [`NewUninitialized`]: a DRBG constructed with no entropy, to be seeded by the caller.

// Imports needed for docs
#[allow(unused_imports)]
use crate::SP800_90A_DRBG;
// end of imports needed for docs

/// Constructs a DRBG with no seed at all.
///
/// # 🚨 Security Considerations 🚨
/// The value is unusable until [`SP800_90A_DRBG::instantiate`] has been called, and everything
/// built on its output is only as strong as the seed material that call is given. Nothing here
/// checks that material. `HashDRBG80090A::new_from_os` seeds from the OS and is the constructor
/// to use where the `std` feature provides it, and [`ReseedingDRBG`](crate::ReseedingDRBG) is the
/// one for an application with an entropy source of its own; this exists for them, for the SP
/// 800-90A known-answer tests and for what neither covers.
///
/// A trait rather than an inherent constructor so that it is only reachable with this module's
/// path in scope; see [`bouncycastle_core::hazmat`].
pub trait NewUninitialized: Sized {
    /// Creates an uninstantiated instance; call [`SP800_90A_DRBG::instantiate`] before use.
    fn new_uninitialized() -> Self;
}
