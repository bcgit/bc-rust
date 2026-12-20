//! Helpers shared by the `hmac_fips_*` test binaries.

#![allow(dead_code)]

use bouncycastle_core::errors::MACError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// RFC 4231 Section 4.2, "Test Case 1": Key, Data and HMAC-SHA-256.
pub const TC1_KEY: [u8; 20] = [0x0b; 20];
pub const TC1_DATA: &[u8] = b"Hi There";
pub const TC1_HMAC_SHA256: &str =
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

/// An HMAC key over `H` from RFC 4231 Test Case 1's key, through the weak-key constructor (the
/// key is below most of the HMACs' strengths).
pub fn key<H: HMACParams>() -> Result<HMACKey<H>, MACError> {
    let material = KeyMaterial::<20>::from_bytes_as_type(&TC1_KEY, KeyType::MACKey).unwrap();
    HMACKey::<H>::from_key_material_allow_weak(&material)
}

/// Every key of an HMAC over SHA-1, SHA-2 or SHA-3 is made.
pub fn assert_every_gated_key_admitted() {
    assert!(key::<SHA1>().is_ok());
    assert!(key::<SHA224>().is_ok());
    assert!(key::<SHA256>().is_ok());
    assert!(key::<SHA384>().is_ok());
    assert!(key::<SHA512>().is_ok());
    assert!(key::<SHA512_224>().is_ok());
    assert!(key::<SHA512_256>().is_ok());
    assert!(key::<SHA3_224>().is_ok());
    assert!(key::<SHA3_256>().is_ok());
    assert!(key::<SHA3_384>().is_ok());
    assert!(key::<SHA3_512>().is_ok());
}

/// Every key of an HMAC over SHA-1, SHA-2 or SHA-3 is refused with `status`, by both constructors.
pub fn assert_every_gated_key_refused(status: SelfTestStatus) {
    let refused = Some(MACError::SelfTestNotPassed(status));
    assert_eq!(key::<SHA1>().err(), refused);
    assert_eq!(key::<SHA224>().err(), refused);
    assert_eq!(key::<SHA256>().err(), refused);
    assert_eq!(key::<SHA384>().err(), refused);
    assert_eq!(key::<SHA512>().err(), refused);
    assert_eq!(key::<SHA512_224>().err(), refused);
    assert_eq!(key::<SHA512_256>().err(), refused);
    assert_eq!(key::<SHA3_224>().err(), refused);
    assert_eq!(key::<SHA3_256>().err(), refused);
    assert_eq!(key::<SHA3_384>().err(), refused);
    assert_eq!(key::<SHA3_512>().err(), refused);
    let strong = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
    assert_eq!(HMACKey::<SHA256>::from_key_material(&strong).err(), refused);
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}
