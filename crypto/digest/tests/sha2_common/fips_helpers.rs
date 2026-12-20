//! Helpers shared by the `sha2_fips_*` test binaries: every way of making a SHA-2 hash, and
//! checks that each one is made, or refused: with a panic, or `from_suspended` with an error.

#![allow(dead_code)]

use bouncycastle_core::errors::SuspendableError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hex;
use bouncycastle_core::traits::{Hash, HashOneShot, Suspendable};
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256, SHA512t};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// CAVP SHA*ShortMsg.rsp, `Len = 8` (the first one-byte message of each file): Msg, MD.
pub const SHA224_LEN8: (u8, &str) =
    (0x84, "3cd36921df5d6963e73739cf4d20211e2d8877c19cff087ade9d0e3a");
pub const SHA256_LEN8: (u8, &str) =
    (0xd3, "28969cdfa74a12c82f3bad960b0b000aca2ac329deea5c2328ebc6f2ba9802c1");
pub const SHA384_LEN8: (u8, &str) = (
    0xc5,
    concat!(
        "b52b72da75d0666379e20f9b4a79c33a329a01f06a2fb786",
        "5c9062a28c1de860ba432edfd86b4cb1cb8a75b46076e3b1",
    ),
);
pub const SHA512_LEN8: (u8, &str) = (
    0x21,
    concat!(
        "3831a6a6155e509dee59a7f451eb35324d8f8f2df6e3708894740f98fdee2388",
        "9f4de5adb0c5010dfb555cda77c8ab5dc902094c52de3278f35a75ebc25f093a",
    ),
);

fn check<H: HashOneShot>(vector: (u8, &str)) {
    assert_eq!(H::hash(&[vector.0]), hex::decode(vector.1).unwrap());
}

/// Every way of making a SHA-224 or SHA-256 hash; each one hashes.
pub fn make_every_sha256_family_hash() {
    check::<SHA224>(SHA224_LEN8);
    check::<SHA256>(SHA256_LEN8);
    let _ = SHA256::default().do_final();
    let suspended = SHA224::new().suspend();
    let _ = SHA224::from_suspended(suspended).unwrap().do_final();
}

/// Every way of making a SHA-384, SHA-512 or SHA-512/t hash; each one hashes.
pub fn make_every_sha512_family_hash() {
    check::<SHA384>(SHA384_LEN8);
    check::<SHA512>(SHA512_LEN8);
    let _ = SHA512_224::new().do_final();
    let _ = SHA512_256::default().do_final();
    let _ = SHA512t::<96>::hash(b"");
    let suspended = SHA512::new().suspend();
    let _ = SHA512::from_suspended(suspended).unwrap().do_final();
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// `from_suspended`'s refusal with `status`.
fn refused(status: SelfTestStatus) -> Option<SuspendableError> {
    Some(SuspendableError::SelfTestNotPassed(status))
}

/// Every constructor of the SHA-256 family panics, and `from_suspended` returns `status`.
pub fn assert_every_sha256_family_hash_refused(suspended: [u8; 108], status: SelfTestStatus) {
    assert!(panics(SHA256::new));
    assert!(panics(SHA224::new));
    assert!(panics(SHA256::default));
    assert!(panics(|| SHA224::hash(b"")));
    assert_eq!(SHA256::from_suspended(suspended).err(), refused(status));
    assert_eq!(SHA224::from_suspended(suspended).err(), refused(status));
}

/// Every constructor of the SHA-512 family panics, and `from_suspended` returns `status`.
pub fn assert_every_sha512_family_hash_refused(suspended: [u8; 204], status: SelfTestStatus) {
    assert!(panics(SHA512::new));
    assert!(panics(SHA384::new));
    assert!(panics(SHA512_224::default));
    assert!(panics(|| SHA512_256::hash(b"")));
    assert!(panics(|| SHA512t::<96>::hash(b"")));
    assert_eq!(SHA512::from_suspended(suspended).err(), refused(status));
    assert_eq!(SHA384::from_suspended(suspended).err(), refused(status));
    assert_eq!(SHA512t::<96>::from_suspended(suspended).err(), refused(status));
}
