//! Helpers shared by the `hkdf_fips_*`, `concatkdf_fips_*` and `x963kdf_fips_*` test binaries.

#![allow(dead_code)]

use bouncycastle_core::errors::{KDFError, MACError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial0, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::concatkdf::{ConcatKDF, ConcatKDFParams};
use bouncycastle_digest::hkdf::{HKDF, HKDFParams};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use bouncycastle_digest::x963kdf::{X963KDF, X963KDFParams};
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
