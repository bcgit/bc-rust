//! Helpers shared by the `hkdf_fips_*`, `concatkdf_fips_*`, `x963kdf_fips_*` and
//! `pbkdf2_fips_*` test binaries.

#![allow(dead_code)]

use bouncycastle_core::errors::{KDFError, MACError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::concatkdf::{ConcatKDF, ConcatKDFParams};
use bouncycastle_digest::hkdf::{HKDF, HKDFParams};
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::pbkdf2::PBKDF2;
use bouncycastle_digest::pbkdf2::hazmat::{derive_key_allow_weak_out, pbkdf2_into};
use bouncycastle_digest::scrypt::{Scrypt, ScryptParams, hazmat as scrypt_hazmat};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use bouncycastle_digest::x963kdf::{X963KDF, X963KDFParams};
use core::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// RFC 5869 Appendix A.3, "Test Case 3" (SHA-256, zero-length salt and info): IKM and OKM.
pub const TC3_IKM: [u8; 22] = [0x0b; 22];
pub const TC3_OKM: &str =
    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";

/// 32 bytes of full-entropy keying material.
pub fn ikm() -> KeyMaterial<32> {
    KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::CryptographicRandom).unwrap()
}

/// An output buffer holding stale bytes, so that a test can see it zeroized.
pub fn stale() -> KeyMaterial<64> {
    KeyMaterial::<64>::from_bytes_as_type(&[0xA5; 64], KeyType::CryptographicRandom).unwrap()
}

/// 32 bytes through an `HKDF<H>`'s `KDF` derivation, into a buffer that held stale bytes; the
/// buffer is returned with the result, to check what a refusal left in it.
pub fn hkdf<H: HKDFParams>() -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let mut out = stale();
    (HKDF::<H>::new().derive_key_out(&ikm(), b"info", 32, &mut out), out)
}

/// As [`hkdf`], for the one-step KDF over `H`.
pub fn concatkdf<H: ConcatKDFParams>() -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let mut out = stale();
    (ConcatKDF::<H>::new().derive_key_out(&ikm(), b"info", 32, &mut out), out)
}

/// As [`hkdf`], for the ANSI X9.63 KDF over `H`.
pub fn x963kdf<H: X963KDFParams>() -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let mut out = stale();
    (X963KDF::<H>::new().derive_key_out(&ikm(), b"info", 32, &mut out), out)
}

/// PBKDF2 over HMAC with `H`: 32 bytes, two iterations, into a buffer that held stale bytes.
pub fn pbkdf2<H: HMACParams>() -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let mut out = stale();
    let two = NonZeroU32::new(2).unwrap();
    (PBKDF2::<H>::derive_key_out(&ikm(), &[0x5a; 16], two, 32, &mut out), out)
}

/// As [`pbkdf2`], through the plain-buffer form.
pub fn pbkdf2_plain<H: HMACParams>() -> (Result<usize, KDFError>, [u8; 32]) {
    let mut out = [0xA5; 32];
    let two = NonZeroU32::new(2).unwrap();
    (pbkdf2_into::<H>(&[&ikm()], &[0x5a; 16], two, &mut out), out)
}

/// As [`pbkdf2`], through the form that takes a password of any length.
pub fn pbkdf2_allow_weak<H: HMACParams>() -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let mut out = stale();
    let two = NonZeroU32::new(2).unwrap();
    (derive_key_allow_weak_out::<H>(&ikm(), &[0x5a; 16], two, 32, &mut out), out)
}

/// The smallest scrypt: `N = 2`, `r = 1`, `p = 1`.
fn scrypt_instance() -> Scrypt {
    Scrypt::new(ScryptParams::new(1, 1, 1).unwrap())
}

/// scrypt, which passes PBKDF2-HMAC-SHA256's gate: 32 bytes through each of its forms, the
/// ordinary one and the one that takes a password of any length over caller memory and, with
/// `alloc`, each over its own.
pub fn scrypt() -> Vec<(Result<usize, KDFError>, KeyMaterial<64>)> {
    let scrypt = scrypt_instance();
    let mut work = vec![0u8; scrypt.params().work_len()];
    let mut results = Vec::new();
    let mut out = stale();
    let result = scrypt.derive_key_with_memory_out(&ikm(), b"salt", 32, &mut work, &mut out);
    results.push((result, out));
    let mut out = stale();
    let result = scrypt_hazmat::derive_key_allow_weak_with_memory_out(
        &scrypt,
        &ikm(),
        b"salt",
        32,
        &mut work,
        &mut out,
    );
    results.push((result, out));
    #[cfg(feature = "alloc")]
    {
        let mut out = stale();
        results.push((scrypt.derive_key_out(&ikm(), b"salt", 32, &mut out), out));
        let mut out = stale();
        let result =
            scrypt_hazmat::derive_key_allow_weak_out(&scrypt, &ikm(), b"salt", 32, &mut out);
        results.push((result, out));
    }
    results
}

/// Every PBKDF2 over SHA-1, SHA-2 or SHA-3 derives, the same through its three entry points,
/// and so does scrypt, the same through each of its own.
pub fn assert_every_gated_pbkdf2_admitted() {
    fn admitted<H: HMACParams>() {
        let (result, out) = pbkdf2::<H>();
        assert_eq!(result, Ok(32));
        let (result, plain) = pbkdf2_plain::<H>();
        assert_eq!(result, Ok(32));
        assert_eq!(out.ref_to_bytes(), plain);
        let (result, weak) = pbkdf2_allow_weak::<H>();
        assert_eq!(result, Ok(32));
        assert_eq!(out.ref_to_bytes(), weak.ref_to_bytes());
    }
    let derived = scrypt();
    for (i, (result, out)) in derived.iter().enumerate() {
        assert_eq!(*result, Ok(32), "scrypt, form {i}");
        assert_eq!(out.ref_to_bytes(), derived[0].1.ref_to_bytes(), "scrypt, form {i}");
    }
    admitted::<SHA1>();
    admitted::<SHA224>();
    admitted::<SHA256>();
    admitted::<SHA384>();
    admitted::<SHA512>();
    admitted::<SHA512_224>();
    admitted::<SHA512_256>();
    admitted::<SHA3_224>();
    admitted::<SHA3_256>();
    admitted::<SHA3_384>();
    admitted::<SHA3_512>();
}

/// Every PBKDF2 over SHA-1, SHA-2 or SHA-3 is refused with `status` through its three entry
/// points, its output zeroized, and so is scrypt through each of its own, before it looks at its
/// working memory or its limit on it.
pub fn assert_every_gated_pbkdf2_refused(status: SelfTestStatus) {
    fn refused<H: HMACParams>(status: SelfTestStatus) {
        assert_refused(pbkdf2::<H>(), status);
        assert_eq!(pbkdf2_plain::<H>(), (Err(KDFError::SelfTestNotPassed(status)), [0; 32]));
        assert_refused(pbkdf2_allow_weak::<H>(), status);
    }
    for derivation in scrypt() {
        assert_refused(derivation, status);
    }
    let scrypt = scrypt_instance();
    let mut out = stale();
    let result = scrypt.derive_key_with_memory_out(&ikm(), b"salt", 32, &mut [], &mut out);
    assert_refused((result, out), status);
    let mut out = stale();
    let result = scrypt_hazmat::derive_key_allow_weak_with_memory_out(
        &scrypt,
        &ikm(),
        b"salt",
        32,
        &mut [],
        &mut out,
    );
    assert_refused((result, out), status);
    #[cfg(feature = "alloc")]
    {
        let scrypt = scrypt_instance().with_max_work_len(0);
        let mut out = stale();
        assert_refused((scrypt.derive_key_out(&ikm(), b"salt", 32, &mut out), out), status);
        let mut out = stale();
        let result =
            scrypt_hazmat::derive_key_allow_weak_out(&scrypt, &ikm(), b"salt", 32, &mut out);
        assert_refused((result, out), status);
    }
    refused::<SHA1>(status);
    refused::<SHA224>(status);
    refused::<SHA256>(status);
    refused::<SHA384>(status);
    refused::<SHA512>(status);
    refused::<SHA512_224>(status);
    refused::<SHA512_256>(status);
    refused::<SHA3_224>(status);
    refused::<SHA3_256>(status);
    refused::<SHA3_384>(status);
    refused::<SHA3_512>(status);
}

/// Every HKDF over SHA-2 or SHA-3 derives.
pub fn assert_every_gated_hkdf_admitted() {
    assert_eq!(hkdf::<SHA224>().0, Ok(32));
    assert_eq!(hkdf::<SHA256>().0, Ok(32));
    assert_eq!(hkdf::<SHA384>().0, Ok(32));
    assert_eq!(hkdf::<SHA512>().0, Ok(32));
    assert_eq!(hkdf::<SHA512_224>().0, Ok(32));
    assert_eq!(hkdf::<SHA512_256>().0, Ok(32));
    assert_eq!(hkdf::<SHA3_224>().0, Ok(32));
    assert_eq!(hkdf::<SHA3_256>().0, Ok(32));
    assert_eq!(hkdf::<SHA3_384>().0, Ok(32));
    assert_eq!(hkdf::<SHA3_512>().0, Ok(32));
}

/// Every one-step KDF over SHA-2 or SHA-3 derives.
pub fn assert_every_gated_concatkdf_admitted() {
    assert_eq!(concatkdf::<SHA224>().0, Ok(32));
    assert_eq!(concatkdf::<SHA256>().0, Ok(32));
    assert_eq!(concatkdf::<SHA384>().0, Ok(32));
    assert_eq!(concatkdf::<SHA512>().0, Ok(32));
    assert_eq!(concatkdf::<SHA512_224>().0, Ok(32));
    assert_eq!(concatkdf::<SHA512_256>().0, Ok(32));
    assert_eq!(concatkdf::<SHA3_224>().0, Ok(32));
    assert_eq!(concatkdf::<SHA3_256>().0, Ok(32));
    assert_eq!(concatkdf::<SHA3_384>().0, Ok(32));
    assert_eq!(concatkdf::<SHA3_512>().0, Ok(32));
}

/// Every ANSI X9.63 KDF over SHA-2 derives.
pub fn assert_every_gated_x963kdf_admitted() {
    assert_eq!(x963kdf::<SHA224>().0, Ok(32));
    assert_eq!(x963kdf::<SHA256>().0, Ok(32));
    assert_eq!(x963kdf::<SHA384>().0, Ok(32));
    assert_eq!(x963kdf::<SHA512>().0, Ok(32));
}

/// A refused derivation: `KDFError::SelfTestNotPassed(status)`, and nothing left in the buffer.
fn assert_refused(
    (result, out): (Result<usize, KDFError>, KeyMaterial<64>),
    status: SelfTestStatus,
) {
    assert_eq!(result, Err(KDFError::SelfTestNotPassed(status)));
    assert_eq!(out.key_len(), 0);
    assert_eq!(out.key_type(), KeyType::Zeroized);
}

/// Every HKDF over SHA-2 or SHA-3 is refused with `status`, through every entry point:
/// `with_salt`, the `KDF` derivations, `extract_and_expand_out` and `expand_out` as HKDF's own
/// `KDFError`, and the extract-only calls as `MACError`.
pub fn assert_every_gated_hkdf_refused(status: SelfTestStatus) {
    assert_refused(hkdf::<SHA224>(), status);
    assert_refused(hkdf::<SHA256>(), status);
    assert_refused(hkdf::<SHA384>(), status);
    assert_refused(hkdf::<SHA512>(), status);
    assert_refused(hkdf::<SHA512_224>(), status);
    assert_refused(hkdf::<SHA512_256>(), status);
    assert_refused(hkdf::<SHA3_224>(), status);
    assert_refused(hkdf::<SHA3_256>(), status);
    assert_refused(hkdf::<SHA3_384>(), status);
    assert_refused(hkdf::<SHA3_512>(), status);

    let refused = || Err(KDFError::SelfTestNotPassed(status));
    let salt = KeyMaterial::<16>::from_bytes_as_type(&[0x01; 16], KeyType::MACKey).unwrap();
    assert_eq!(HKDF::<SHA256>::new().with_salt(&salt).map(|_| 0), refused());
    let mut out = stale();
    assert_eq!(HKDF::<SHA256>::extract_and_expand_out(&salt, &ikm(), b"", 32, &mut out), refused());
    assert_eq!(out.key_len(), 0);
    let mut out = stale();
    assert_eq!(HKDF::<SHA256>::expand_out(&ikm(), b"", 32, &mut out), refused());
    assert_eq!(out.key_len(), 0);

    let mac_refused = Some(MACError::SelfTestNotPassed(status));
    assert_eq!(HKDF::<SHA3_256>::extract(&KeyMaterial0::new(), &ikm()).err(), mac_refused);
    assert_eq!(HKDF::<SHA256>::new().do_extract_init(&salt).err(), mac_refused);
}

/// Every one-step KDF over SHA-2 or SHA-3 is refused with `status`, its output zeroized.
pub fn assert_every_gated_concatkdf_refused(status: SelfTestStatus) {
    assert_refused(concatkdf::<SHA224>(), status);
    assert_refused(concatkdf::<SHA256>(), status);
    assert_refused(concatkdf::<SHA384>(), status);
    assert_refused(concatkdf::<SHA512>(), status);
    assert_refused(concatkdf::<SHA512_224>(), status);
    assert_refused(concatkdf::<SHA512_256>(), status);
    assert_refused(concatkdf::<SHA3_224>(), status);
    assert_refused(concatkdf::<SHA3_256>(), status);
    assert_refused(concatkdf::<SHA3_384>(), status);
    assert_refused(concatkdf::<SHA3_512>(), status);
    // The multi-key derivation goes through the same gate.
    let mut out = stale();
    let keys: [&dyn KeyMaterialTrait; 1] = [&ikm()];
    assert_eq!(
        ConcatKDF::<SHA256>::new().derive_key_from_multiple_out(&keys, b"", 32, &mut out),
        Err(KDFError::SelfTestNotPassed(status))
    );
    assert_eq!(out.key_len(), 0);
}

/// Every ANSI X9.63 KDF over SHA-2 is refused with `status`, its output zeroized.
pub fn assert_every_gated_x963kdf_refused(status: SelfTestStatus) {
    assert_refused(x963kdf::<SHA224>(), status);
    assert_refused(x963kdf::<SHA256>(), status);
    assert_refused(x963kdf::<SHA384>(), status);
    assert_refused(x963kdf::<SHA512>(), status);
    let mut out = stale();
    let keys: [&dyn KeyMaterialTrait; 1] = [&ikm()];
    assert_eq!(
        X963KDF::<SHA256>::new().derive_key_from_multiple_out(&keys, b"", 32, &mut out),
        Err(KDFError::SelfTestNotPassed(status))
    );
    assert_eq!(out.key_len(), 0);
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}
