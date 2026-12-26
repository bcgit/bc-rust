//! The FIPS 140-3 module-wide gate, as both FrodoKEM modules ask it. FrodoKEM is not an approved
//! algorithm and has no self-test of its own, so what holds its services back is
//! `bouncycastle_digest::integrity::module_gate`: it refuses in the error state and, in a
//! program built with `--cfg bouncycastle_fips_integrity`, until the software integrity test
//! has passed. Every function here does nothing, and costs nothing, without the `fips` cargo
//! feature, so the call sites carry no `cfg`.
//!
//! An operation that runs under a stack wipe asks from its never-inlined body, below the wipe's
//! frame, so that the gate adds no frame between the operation's caller and the wipe.

use bouncycastle_core::errors::{KEMError, KeyDecodingError};

/// The name of the service in a panic.
#[cfg(feature = "fips")]
const SERVICE: &str = "FrodoKEM";

/// The gate of a function that makes a key pair, a worker, a ciphertext or a shared secret and
/// returns a [`KEMError`].
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(KEMError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of the decoding of a private key, which hashes the public key or generates the key
/// pair again, and of an expanded public key, which generates A. A [`KeyDecodingError`] carries
/// a message only, so the refusal is this one.
///
/// # Errors
/// With the `fips` feature, [`KeyDecodingError`] with [`NOT_OPERATIONAL`] if the gate refuses.
#[inline(always)]
pub(crate) fn admit_decoding() -> Result<(), KeyDecodingError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(|_| KeyDecodingError(NOT_OPERATIONAL))?;
    Ok(())
}

/// The gate of the decoding of a public key, which hashes it: [`admit_decoding`]'s, asked
/// after the SHA-3 self-test where that has not run, so that a failure of it is this refusal.
///
/// # Errors
/// With the `fips` feature, [`KeyDecodingError`] with [`NOT_OPERATIONAL`] if the gate refuses.
#[inline(always)]
pub(crate) fn admit_public_key_decoding() -> Result<(), KeyDecodingError> {
    #[cfg(feature = "fips")]
    crate::public_key_gate::admit().map_err(|_| KeyDecodingError(NOT_OPERATIONAL))?;
    Ok(())
}

/// What [`admit_decoding`] refuses with.
#[cfg(feature = "fips")]
pub(crate) const NOT_OPERATIONAL: &str = "FrodoKEM cannot be used: the FIPS 140-3 module is in \
     the error state or its pre-operational self-tests have not passed";

/// The gate of a function that returns no `Result`: the expanding of a key, and the writing out
/// of a private key or its seed, which is data output (AS03.07, quoted in the
/// `bouncycastle-fips` crate docs).
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
pub(crate) fn require() {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::require_module_gate(SERVICE);
}

/// [`require`] for a private key's encoding into `out`, which a refusal leaves all zero.
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
pub(crate) fn require_or_clear(out: &mut [u8]) {
    #[cfg(feature = "fips")]
    if bouncycastle_digest::integrity::module_gate().is_err() {
        out.fill(0);
        bouncycastle_digest::integrity::require_module_gate(SERVICE);
    }
    #[cfg(not(feature = "fips"))]
    let _ = out;
}
