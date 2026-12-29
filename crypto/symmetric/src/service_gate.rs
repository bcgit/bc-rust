//! The FIPS 140-3 module-wide gate, as the services of this crate that have no self-test of their
//! own call it: SM4, ARIA, Camellia, two-key TDEA, ChaCha20, Poly1305, ChaCha20-Poly1305, TSS1, the
//! SP 800-108 KDFs over an HMAC that is not approved, a key of any mode over a permutation from
//! outside the crate, each function of a mode that makes a worker or runs a one-shot, and the
//! stream cipher over a keystream from outside the crate. (The steps of a worker stop through
//! `BlockPermutation::assert_operational` and `KeyStream::assert_operational`, whose provided
//! bodies are the error-state check; see the `modes` docs.)
//! Every function here does nothing, and costs nothing, without the `fips` cargo feature, so the
//! call sites carry no `cfg` (those of the modes and the KDFs do, see `admit_mode`). With it they
//! are `bouncycastle_digest::integrity::module_gate` (where a service is made) and the error-state
//! check of `bouncycastle_core::fips` (at each later step); the rule for which is used where is in
//! that module's docs, "The module-wide gate".

use crate::tss1::TSS1Error;
#[cfg(feature = "fips")]
use bouncycastle_core::errors::KDFError;
use bouncycastle_core::errors::SymmetricCipherError;

/// The gate of a constructor of `service` that returns no `Result`.
///
/// # Panics
/// With the `fips` feature, if the module is in the FIPS 140-3 error state or, in a program
/// built with `--cfg bouncycastle_fips_integrity`, its software integrity test fails.
#[inline(always)]
pub(crate) fn require(service: &str) {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::require_module_gate(service);
    #[cfg(not(feature = "fips"))]
    let _ = service;
}

/// The check before a step of an existing object of `service` that takes in or gives out data.
///
/// # Panics
/// With the `fips` feature, if the module is in the FIPS 140-3 error state.
#[inline(always)]
pub(crate) fn assert_operational(service: &str) {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::assert_service_operational(service);
    #[cfg(not(feature = "fips"))]
    let _ = service;
}

/// The gate of a function that makes a cipher key and returns a [`SymmetricCipherError`].
///
/// # Errors
/// With the `fips` feature, `SymmetricCipherError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_key() -> Result<(), SymmetricCipherError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate()
        .map_err(SymmetricCipherError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a function that makes a worker of a mode, or runs a mode's one-shot, and returns
/// a [`SymmetricCipherError`]. A mode over a permutation from outside the crate has passed no
/// other, if its key state was made through the hazmat `Mode` traits and not by a key.
///
/// It exists only with the `fips` feature, and the modes call it, and [`require`] beside it,
/// under that `cfg`: a call that does nothing still moved what the compiler inlined, here and
/// in functions that had no such call. The check that opens an `_out` step of a stream mode,
/// CFB, CFB8 or CBC-CS is not one of these: it is the permutation's or keystream's own hook,
/// which one from outside the crate may stop through in any build, so it carries no `cfg`.
///
/// # Errors
/// `SymmetricCipherError::SelfTestNotPassed` if the gate refuses.
#[cfg(feature = "fips")]
#[inline(always)]
pub(crate) fn admit_mode() -> Result<(), SymmetricCipherError> {
    admit_key()
}

/// [`admit_mode`] for a function that returns a [`MACError`](bouncycastle_core::errors::MACError).
///
/// # Errors
/// `MACError::SelfTestNotPassed` if the gate refuses.
#[cfg(feature = "fips")]
#[inline(always)]
pub(crate) fn admit_mac() -> Result<(), bouncycastle_core::errors::MACError> {
    bouncycastle_digest::integrity::module_gate()
        .map_err(bouncycastle_core::errors::MACError::SelfTestNotPassed)
}

/// The gate of a derivation, which makes a derived output and returns a [`KDFError`]. It exists
/// only with the `fips` feature, as its call site does.
///
/// # Errors
/// `KDFError::SelfTestNotPassed` if the gate refuses.
#[cfg(feature = "fips")]
#[inline(always)]
pub(crate) fn admit_derivation() -> Result<(), KDFError> {
    bouncycastle_digest::integrity::module_gate().map_err(KDFError::SelfTestNotPassed)
}

/// The gate of a TSS1 split or recombination, which gives out shares or a secret and returns a
/// [`TSS1Error`].
///
/// # Errors
/// With the `fips` feature, `TSS1Error::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_sharing() -> Result<(), TSS1Error> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(TSS1Error::SelfTestNotPassed)?;
    Ok(())
}
