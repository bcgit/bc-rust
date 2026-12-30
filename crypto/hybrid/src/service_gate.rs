//! The FIPS 140-3 gates, as the crate's three modules ask them. None of X25519MLKEM768, Composite
//! ML-DSA and HPKE is an approved service of the module or has a self-test of its own.
//! X25519MLKEM768, an allowed one, rests on ML-KEM, and [`admit_x25519mlkem768`] holds the whole
//! of it back until ML-KEM's self-test has passed. What holds the other two back is
//! `bouncycastle_digest::integrity::module_gate`, asked where a key, a worker
//! or an output is made and ahead of the gates of the algorithms underneath, which wait for their
//! own self-tests besides. At each later step of a worker or an HPKE context it is the
//! error-state check of `bouncycastle_core::fips`; the rule for which is used where is in that
//! module's docs, "The two kinds of gate". Every function here does nothing, and costs nothing,
//! without the `fips` cargo feature, so the call sites carry no `cfg`.
//!
//! A gate is asked where its answer comes ahead of any error the arguments would get, and an
//! output buffer is zeroized on a refusal. X25519MLKEM768, which runs under a stack wipe, asks
//! below the wipe, so that the gate adds no frame between the operation's caller and the wipe.

use bouncycastle_core::errors::{KEMError, KeyDecodingError, SignatureError, SymmetricCipherError};

/// The gate of a function that makes an HPKE context.
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_kem() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(KEMError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of every X25519MLKEM768 service but the decoding of a public key: a key pair, a worker,
/// a ciphertext or a shared secret. It is ML-KEM's own, asked for the combination as a whole:
/// the self-test of `bouncycastle_pqc::mlkem`, the implementation it is built on, which the first
/// use runs, and then the module-wide gate. So nothing is drawn, and no X25519 is computed, before
/// it has passed. X25519 has no self-test, and neither has the combination.
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` if ML-KEM's self-test has not passed and
/// does not pass now, or the module-wide gate refuses.
#[inline(always)]
pub(crate) fn admit_x25519mlkem768() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    if bouncycastle_pqc::mlkem::self_test_status()
        != bouncycastle_core::fips::SelfTestStatus::Passed
    {
        mlkem_first_use()?;
    }
    admit_kem()
}

/// ML-KEM's self-test at a first use, out of line so that its frames are not the gated operation's.
/// In the error state it runs nothing and fails; while another thread runs it, it waits.
#[cfg(feature = "fips")]
#[cold]
#[inline(never)]
fn mlkem_first_use() -> Result<(), KEMError> {
    bouncycastle_pqc::mlkem::self_test().map_err(|e| KEMError::SelfTestNotPassed(e.status()))
}

/// [`admit_kem`] for a composite key pair, signer, verifier, signature or verification.
///
/// # Errors
/// With the `fips` feature, `SignatureError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_signature() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(SignatureError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of the decoding of a key: a private one's expands or computes over it, and a public
/// one's hashes its ML-KEM or ML-DSA half. A [`KeyDecodingError`] carries a message only, so the
/// refusal is `refusal`, which names the service.
///
/// # Errors
/// With the `fips` feature, [`KeyDecodingError`] with `refusal` if the gate refuses.
#[inline(always)]
pub(crate) fn admit_decoding(refusal: &'static str) -> Result<(), KeyDecodingError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(|_| KeyDecodingError(refusal))?;
    #[cfg(not(feature = "fips"))]
    let _ = refusal;
    Ok(())
}

/// The check before a step of an existing X25519MLKEM768 worker, by which one made before the
/// module failed stops.
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` in the error state.
#[inline(always)]
pub(crate) fn check_kem() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::check_operational().map_err(KEMError::SelfTestNotPassed)?;
    Ok(())
}

/// [`check_kem`] for the final step of a composite signer, verifier or pre-hasher.
///
/// # Errors
/// With the `fips` feature, `SignatureError::SelfTestNotPassed` in the error state.
#[inline(always)]
pub(crate) fn check_signature() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::check_operational().map_err(SignatureError::SelfTestNotPassed)?;
    Ok(())
}

/// [`check_kem`] for an HPKE context's seal and open.
///
/// # Errors
/// With the `fips` feature, `SymmetricCipherError::SelfTestNotPassed` in the error state.
#[inline(always)]
pub(crate) fn check_aead() -> Result<(), SymmetricCipherError> {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::check_operational()
        .map_err(SymmetricCipherError::SelfTestNotPassed)?;
    Ok(())
}

/// The check before a step of an existing object of `service` that returns no `Result`.
///
/// # Panics
/// With the `fips` feature, in the error state.
#[inline(always)]
pub(crate) fn assert_operational(service: &str) {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::assert_service_operational(service);
    #[cfg(not(feature = "fips"))]
    let _ = service;
}

/// The gate of a function of `service` that returns no `Result`: the making of a pre-hasher.
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
pub(crate) fn require(service: &str) {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::require_module_gate(service);
    #[cfg(not(feature = "fips"))]
    let _ = service;
}

/// [`require`] for a private key's encoding into `out`, which a refusal leaves all zero: writing
/// a private key out is data output (AS03.07, quoted in the `bouncycastle-fips` crate docs).
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
pub(crate) fn require_or_clear(service: &str, out: &mut [u8]) {
    #[cfg(feature = "fips")]
    if bouncycastle_digest::integrity::module_gate().is_err() {
        out.fill(0);
        bouncycastle_digest::integrity::require_module_gate(service);
    }
    #[cfg(not(feature = "fips"))]
    let _ = (service, out);
}
