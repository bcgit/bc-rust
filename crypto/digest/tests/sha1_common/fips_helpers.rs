//! Helpers shared by the `sha1_fips_*` test binaries: every way of making a SHA-1 hash, and
//! checks that each one is made, or refused: with a panic, or `from_suspended` with an error.

#![allow(dead_code)]

use bouncycastle_core::errors::SuspendableError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hex;
use bouncycastle_core::traits::{Hash, HashOneShot, Suspendable};
use bouncycastle_digest::sha1::SHA1;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// CAVP SHA1ShortMsg.rsp, `Len = 8` (the first one-byte message of the file): Msg, MD.
pub const SHA1_LEN8: (u8, &str) = (0x36, "c1dfd96eea8cc2b62785275bca38ac261256e278");

/// Every way of making a SHA-1 hash; each one hashes.
pub fn make_every_sha1_hash() {
    assert_eq!(SHA1::hash(&[SHA1_LEN8.0]), hex::decode(SHA1_LEN8.1).unwrap());
    let _ = SHA1::default().do_final();
    let suspended = SHA1::new().suspend();
    let _ = SHA1::from_suspended(suspended).unwrap().do_final();
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// Every constructor of SHA-1 panics, and `from_suspended` returns `status`.
pub fn assert_every_sha1_hash_refused(suspended: [u8; 96], status: SelfTestStatus) {
    assert!(panics(SHA1::new));
    assert!(panics(SHA1::default));
    assert!(panics(|| SHA1::hash(b"")));
    assert_eq!(
        SHA1::from_suspended(suspended).err(),
        Some(SuspendableError::SelfTestNotPassed(status))
    );
}
