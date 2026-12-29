//! The FIPS 140-3 gates, as the RSA services ask them. Signatures, key generation and RSAES-OAEP
//! wait for the RSA self-test (`self_test::require_passed`): [`admit_signing`],
//! [`require_signing`], [`admit_oaep`] and [`admit_transport`]. The rest, the making of a private
//! key and RSASVE, has no self-test of its own, so what holds it back is `bouncycastle_digest::integrity::module_gate`, where a key, a
//! worker or an output is made. At each later step of a worker both make the error-state check of
//! `bouncycastle_core::fips`; the rule for which is used where is in that module's docs, "The
//! module-wide gate". Every function here does nothing, and costs nothing, without the `fips`
//! cargo feature, so the call sites carry no `cfg`.
//!
//! A gate is asked where its answer comes ahead of any error the arguments would get, and an
//! output buffer is zeroized before it is asked. Under a stack wipe it is asked at the level
//! that made the checks before it, so that no frame is added between a caller and the wipe.

#[cfg(feature = "fips")]
use bouncycastle_core::errors::KeyMaterialError;
use bouncycastle_core::errors::{KEMError, KeyDecodingError, KeyTransportError, SignatureError};

use crate::rsa::keys::RSAPrivateComponents;
use crate::rsa::size::RSASigningSize;

/// The name of the service in the panic of a function no algorithm names.
pub(in crate::rsa) const RSA: &str = "RSA";

/// The gate of a function that makes a signer, a verifier, a signature or its encoding, or
/// verifies one, and of key generation, which signs and verifies with each new pair: it admits once the RSA self-test has passed, and runs it if nothing has.
///
/// # Errors
/// With the `fips` feature, `SignatureError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn admit_signing() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    crate::rsa::self_test::require_passed().map_err(SignatureError::SelfTestNotPassed)?;
    Ok(())
}

/// The rule of a key that signs, asked after [`admit_signing`] by every function that makes a
/// signer or a signature. FIPS 186-5 Section 5.4 (e): "The exponent e shall be an odd, positive
/// integer such that 2^16 < e < 2^256". Odd by the key's constructor and below 2^64 by its type,
/// which leaves the lower bound. A key that was never filled is left to its own refusal.
///
/// # Errors
/// With the `fips` feature, `KeyMaterialError::WeakKey` for a filled key whose `e` is 2^16 or
/// less.
#[inline(always)]
pub(in crate::rsa) fn admit_signing_key<K: RSASigningSize>(
    components: &RSAPrivateComponents<K>,
) -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    if components.is_filled() && components.e() <= 1 << 16 {
        return Err(KeyMaterialError::WeakKey(SIGNING_EXPONENT_TOO_SMALL).into());
    }
    #[cfg(not(feature = "fips"))]
    let _ = components;
    Ok(())
}

/// What [`admit_signing_key`] refuses with.
#[cfg(feature = "fips")]
pub(in crate::rsa) const SIGNING_EXPONENT_TOO_SMALL: &str =
    "an RSA key signs only with a public exponent above 2^16";

/// [`admit_signing`] for a function of `service` that returns no `Result`.
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn require_signing(service: &str) {
    #[cfg(feature = "fips")]
    if let Err(status) = crate::rsa::self_test::require_passed() {
        // What refuses is the error state or a missing start-up call, which this names.
        bouncycastle_digest::integrity::require_module_gate(service);
        panic!("{service} cannot be used: the FIPS 140-3 RSA self-test is {status:?}");
    }
    #[cfg(not(feature = "fips"))]
    let _ = service;
}

/// The module-wide gate of a function that makes or validates a key and returns a
/// [`SignatureError`].
///
/// # Errors
/// With the `fips` feature, `SignatureError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn admit_signature() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(SignatureError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of a function that makes an RSAES-OAEP worker: as [`admit_signing`], it admits once
/// the RSA self-test has passed, and runs it if nothing has.
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn admit_oaep() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    crate::rsa::self_test::require_passed().map_err(KEMError::SelfTestNotPassed)?;
    Ok(())
}

/// The module-wide gate of a function that makes an RSASVE worker and returns a [`KEMError`].
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn admit_kem() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(KEMError::SelfTestNotPassed)?;
    Ok(())
}

/// [`admit_oaep`] for the transport of a key under RSAES-OAEP and for its recovery, which return
/// a [`KeyTransportError`].
///
/// # Errors
/// With the `fips` feature, `KeyTransportError::SelfTestNotPassed` if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn admit_transport() -> Result<(), KeyTransportError> {
    #[cfg(feature = "fips")]
    crate::rsa::self_test::require_passed().map_err(KeyTransportError::SelfTestNotPassed)?;
    Ok(())
}

/// The gate of the decoding of a private key, which computes the modulus from its primes. A
/// [`KeyDecodingError`] carries a message only, so the refusal is this one.
///
/// # Errors
/// With the `fips` feature, [`KeyDecodingError`] with [`NOT_OPERATIONAL`] if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn admit_decoding() -> Result<(), KeyDecodingError> {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::module_gate().map_err(|_| KeyDecodingError(NOT_OPERATIONAL))?;
    Ok(())
}

/// What [`admit_decoding`] refuses with.
#[cfg(feature = "fips")]
pub(in crate::rsa) const NOT_OPERATIONAL: &str = "RSA cannot be used: the FIPS 140-3 module is \
     in the error state or its pre-operational self-tests have not passed";

/// The check before the final step of an existing signer or verifier, by which a worker made
/// before the module failed stops.
///
/// # Errors
/// With the `fips` feature, `SignatureError::SelfTestNotPassed` in the error state.
#[inline(always)]
pub(in crate::rsa) fn check_signature() -> Result<(), SignatureError> {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::check_operational().map_err(SignatureError::SelfTestNotPassed)?;
    Ok(())
}

/// [`check_signature`] for a KEM worker's step.
///
/// # Errors
/// With the `fips` feature, `KEMError::SelfTestNotPassed` in the error state.
#[inline(always)]
pub(in crate::rsa) fn check_kem() -> Result<(), KEMError> {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::check_operational().map_err(KEMError::SelfTestNotPassed)?;
    Ok(())
}

/// The check before a step of an existing worker of `service` that returns no `Result`.
///
/// # Panics
/// With the `fips` feature, in the error state.
#[inline(always)]
pub(in crate::rsa) fn assert_operational(service: &str) {
    #[cfg(feature = "fips")]
    bouncycastle_core::fips::assert_service_operational(service);
    #[cfg(not(feature = "fips"))]
    let _ = service;
}

/// The gate of a function of `service` that returns no `Result`: an exponentiation, and the writing out of a private key, which is data output
/// (AS03.07, quoted in the `bouncycastle-fips` crate docs).
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn require(service: &str) {
    #[cfg(feature = "fips")]
    bouncycastle_digest::integrity::require_module_gate(service);
    #[cfg(not(feature = "fips"))]
    let _ = service;
}

/// [`require`] for a private key's encoding into `out`, which a refusal leaves all zero.
///
/// # Panics
/// With the `fips` feature, if the gate refuses.
#[inline(always)]
pub(in crate::rsa) fn require_or_clear(out: &mut [u8]) {
    #[cfg(feature = "fips")]
    if bouncycastle_digest::integrity::module_gate().is_err() {
        out.fill(0);
        bouncycastle_digest::integrity::require_module_gate(RSA);
    }
    #[cfg(not(feature = "fips"))]
    let _ = out;
}
