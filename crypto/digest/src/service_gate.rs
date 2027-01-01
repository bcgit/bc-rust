//! The FIPS 140-3 module-wide gate, as the services of this crate that have no self-test of
//! their own call it: SM3, RIPEMD, BLAKE2, BLAKE3, the KDFs over them and Argon2. Every function here
//! does nothing, and costs nothing, without the `fips` cargo feature, so the call sites carry
//! no `cfg`. With it they are `crate::integrity::module_gate` (where a service is made) and the
//! error-state checks of `bouncycastle_core::fips` (at each later step); the rule for which is
//! used where is in the `integrity` module docs, "The module-wide gate".

use bouncycastle_core::errors::{HashError, KDFError, MACError, SuspendableError};

/// The gate of a constructor of `service` that returns no `Result`.
///
/// # Panics
/// With the `fips` feature, if the module is in the FIPS 140-3 error state or, in a program
/// built with `--cfg bouncycastle_fips_integrity`, its software integrity test fails.
#[inline(always)]
pub(crate) fn require(service: &str) {
    #[cfg(feature = "fips")]
    crate::integrity::require_module_gate(service);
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

/// [`assert_operational`] for a final that returns a [`HashError`].
///
/// # Errors
/// With the `fips` feature, `HashError::SelfTestNotPassed` in the FIPS 140-3 error state.
#[inline(always)]
pub(crate) fn hash_operational() -> Result<(), HashError> {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::check_operational().map_err(HashError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a `from_suspended`, which makes a worker and returns a [`SuspendableError`].
///
/// # Errors
/// With the `fips` feature, `SuspendableError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_resumed() -> Result<(), SuspendableError> {
    #[cfg(feature = "fips")]
    crate::integrity::module_gate().map_err(SuspendableError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a function that makes a MAC key and returns a [`MACError`].
///
/// # Errors
/// With the `fips` feature, `MACError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_mac_key() -> Result<(), MACError> {
    #[cfg(feature = "fips")]
    crate::integrity::module_gate().map_err(MACError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a derivation that returns a [`KDFError`].
///
/// # Errors
/// With the `fips` feature, `KDFError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_derivation() -> Result<(), KDFError> {
    #[cfg(feature = "fips")]
    crate::integrity::module_gate().map_err(KDFError::SelfTestNotPassed)?;
    Ok(())
}

/// [`assert_operational`] for a derivation by an existing object that returns a [`KDFError`].
///
/// # Errors
/// With the `fips` feature, `KDFError::SelfTestNotPassed` in the FIPS 140-3 error state.
#[inline(always)]
pub(crate) fn kdf_operational() -> Result<(), KDFError> {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::check_operational().map_err(KDFError::SelfTestNotPassed)?;
    Ok(())
}
