//! The FIPS 140-3 module-wide gate, as the services of this crate that have no self-test of
//! their own call it: Ed448, X25519 and X448, SM2 signatures and encryption, ECDSA
//! over SM3 or RIPEMD-160, ECC CDH over secp256k1 and the SM2 curve, the DHKEM over
//! those, and the key generation and scalar multiplications of [`crate::hazmat`] and
//! [`crate::curve::Curve`] on every curve. Every function here does nothing, and costs nothing,
//! without the `fips` cargo feature, so the call sites carry no `cfg`. With it they are
//! `bouncycastle_digest::integrity::module_gate` (where a key, a worker or an output is made)
//! and the error-state check of `bouncycastle_core::fips` (at each later step of a worker); the
//! rule for which is used where is in that module's docs, "The module-wide gate".

use bouncycastle_core::errors::{
    KEMError, KeyAgreementError, KeyDecodingError, PublicKeyEncryptionError, RNGError,
    SignatureError,
};

/// The gate of a function of `service` that makes a key or an output and returns no `Result`.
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

/// The check before a step of an existing worker or key of `service` that takes in or gives out
/// data.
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

/// The gate of a function that makes a signature key, a signer, a verifier or a signature and
/// returns a [`SignatureError`].
///
/// # Errors
/// With the `fips` feature, `SignatureError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_signature() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(SignatureError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a function that makes a key-agreement key, an agreement or a shared secret and
/// returns a [`KeyAgreementError`].
///
/// # Errors
/// With the `fips` feature, `KeyAgreementError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_agreement() -> Result<(), KeyAgreementError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(KeyAgreementError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a function that makes a KEM worker, a key pair or an encapsulation and returns a
/// [`KEMError`].
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_kem() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(KEMError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a function that makes an SM2 encryption key, a ciphertext or a plaintext and
/// returns a [`PublicKeyEncryptionError`].
///
/// # Errors
/// With the `fips` feature, `PublicKeyEncryptionError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_encryption() -> Result<(), PublicKeyEncryptionError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate()
        .map_err(PublicKeyEncryptionError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a key generation of [`crate::hazmat`] and [`crate::curve::Curve`], which draws a
/// key pair and returns an [`RNGError`].
///
/// # Errors
/// With the `fips` feature, `RNGError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_draw() -> Result<(), RNGError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(RNGError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of the decoding of a private key that computes the public key as it is decoded:
/// Ed448, which runs its hash for it, X25519, X448 and an SM2 signing key. A [`KeyDecodingError`] carries a message only, so the refusal is this one.
///
/// # Errors
/// With the `fips` feature, [`KeyDecodingError`] with [`NOT_OPERATIONAL`] if the gate refuses.
#[inline(always)]
pub(crate) fn admit_decoding() -> Result<(), KeyDecodingError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(|_| KeyDecodingError(NOT_OPERATIONAL))?;
    Ok(())
}

/// What [`admit_decoding`] refuses with, and the decoding of an Ed25519 private key, which waits
/// for Ed25519's own self-test.
#[cfg(feature = "fips")]
pub(crate) const NOT_OPERATIONAL: &str = "the FIPS 140-3 module is not operational: it is in \
     the error state or its pre-operational self-tests have not passed";
