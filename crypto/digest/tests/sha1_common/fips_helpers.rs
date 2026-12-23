//! Helpers shared by the `sha1_fips_*` test binaries: every way of making a SHA-1 hash or an
//! HMAC-SHA-1 key, and checks that each one is made, or refused: with a panic, or
//! `from_suspended` and the key constructor with an error.

#![allow(dead_code)]

use bouncycastle_core::errors::{MACError, SuspendableError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{Hash, HashOneShot, Suspendable};
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha1::SHA1;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// CAVP SHA1ShortMsg.rsp, `Len = 8` (the first one-byte message of the file): Msg, MD.
pub const SHA1_LEN8: (u8, &str) = (0x36, "c1dfd96eea8cc2b62785275bca38ac261256e278");

/// RFC 2202 Section 3, test_case 1 for HMAC-SHA-1: key, data, digest.
pub const RFC2202_KEY: [u8; 20] = [0x0b; 20];
pub const RFC2202_DATA: &[u8] = b"Hi There";
pub const RFC2202_HMAC_SHA1: &str = "b617318655057264e28bc0b6fb378c8ef146be00";

/// An HMAC-SHA-1 key from RFC 2202's, through the weak-key constructor.
pub fn hmac_key() -> Result<HMACKey<SHA1>, MACError> {
    let material = KeyMaterial::<20>::from_bytes_as_type(&RFC2202_KEY, KeyType::MACKey).unwrap();
    HMACKey::<SHA1>::from_key_material_allow_weak(&material)
}

/// Every way of making a SHA-1 hash; each one hashes. And an HMAC-SHA-1 key, which MACs.
pub fn make_every_sha1_hash() {
    assert_eq!(SHA1::hash(&[SHA1_LEN8.0]), hex::decode(SHA1_LEN8.1).unwrap());
    let _ = SHA1::default().do_final();
    let suspended = SHA1::new().suspend();
    let _ = SHA1::from_suspended(suspended).unwrap().do_final();
    let tag = hmac_key().unwrap().mac(RFC2202_DATA);
    assert_eq!(tag.to_vec(), hex::decode(RFC2202_HMAC_SHA1).unwrap());
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// Every constructor of SHA-1 panics, `from_suspended` returns `status`, and so does an
/// HMAC-SHA-1 key's constructor.
pub fn assert_every_sha1_hash_refused(suspended: [u8; 96], status: SelfTestStatus) {
    assert!(panics(SHA1::new));
    assert!(panics(SHA1::default));
    assert!(panics(|| SHA1::hash(b"")));
    assert_eq!(
        SHA1::from_suspended(suspended).err(),
        Some(SuspendableError::SelfTestNotPassed(status))
    );
    assert_eq!(hmac_key().err(), Some(MACError::SelfTestNotPassed(status)));
}
