//! Helpers shared by the `sha3_fips_*` test binaries: every kind of SHA-3-family object made in
//! each way it can be, and checks that each one is made, or refused.

#![allow(dead_code)]

use bouncycastle_core::errors::{MACError, SuspendableError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{Hash, HashOneShot, Suspendable, XOF, XOFOneShot, XOFSqueezer};
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha3::{
    CSHAKE128, KMAC128Key, KMACXOF256, ParallelHash128, SHA3_224, SHA3_256, SHA3_256Params,
    SHA3_384, SHA3_512, SHA3Params, SHAKE128, SHAKE256, SUSPENDED_SHA3_STATE_LEN, TupleHash256,
};
use bouncycastle_utils::suspendable_state::add_lib_ver;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// ACVP-Server v1.1.0.43, `SHA3-256-2.0`, `tcId` 843: msg, md. The self-test's own vector, here
/// checked through the public API.
pub const SHA3_256_TC843: ([u8; 3], [u8; 32]) = (
    [0x67, 0x79, 0xed],
    [
        0x4c, 0x24, 0xca, 0xf4, 0xfb, 0x1b, 0x38, 0x48, 0xe0, 0xad, 0x71, 0x86, 0x7d, 0xb6, 0xf2,
        0xab, 0xf7, 0x3e, 0xb0, 0xa2, 0xda, 0x0a, 0x67, 0x0e, 0x34, 0xdb, 0x3f, 0xdf, 0x90, 0xab,
        0x3a, 0x6f,
    ],
);

/// A 32-byte MAC key, tagged at 256 bits.
fn mac_key() -> KeyMaterial<32> {
    KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap()
}

/// A KMAC128 key, or why it was refused.
pub fn kmac_key() -> Result<KMAC128Key, MACError> {
    KMAC128Key::from_key_material(&mac_key())
}

/// A KMACXOF256, or why it was refused.
pub fn kmacxof() -> Result<KMACXOF256, MACError> {
    KMACXOF256::new(&mac_key(), b"", false)
}

/// A suspended SHA3-256 state that `from_suspended` accepts, made without a SHA3-256 hash: the
/// version header, SHA3-256's variant tag and an empty sponge.
pub fn suspended_sha3_256_state() -> [u8; SUSPENDED_SHA3_STATE_LEN] {
    let mut state = [0u8; SUSPENDED_SHA3_STATE_LEN];
    add_lib_ver(&mut state)[0] = SHA3_256Params::STATE_TAG;
    state
}

/// Every kind of SHA-3-family object is made, each way it can be, and computes.
pub fn make_every_sha3_family_object() {
    let (msg, md) = SHA3_256_TC843;
    assert_eq!(SHA3_256::hash(&msg), md);
    let _ = SHA3_224::new().do_final();
    let _ = SHA3_384::default().do_final();
    let _ = SHA3_512::hash(b"");
    let _ = SHAKE128::xof(b"", 16);
    let mut shake = SHAKE256::new();
    shake.do_update(b"abc");
    let _ = shake.into_squeezer().do_output(8);
    let _ = CSHAKE128::new(b"", b"S").xof(b"", 16);
    let _ = TupleHash256::<32>::new(b"").do_final();
    let _ = ParallelHash128::<32>::new(NonZeroUsize::new(8).unwrap(), b"").do_final();
    let _ = kmac_key().unwrap().mac(b"");
    let _ = kmacxof().unwrap().into_squeezer().do_output(8);
    let _ = HMACKey::<SHA3_256>::from_key_material(&mac_key()).unwrap().mac(b"");
    let resumed = SHA3_256::from_suspended(suspended_sha3_256_state()).unwrap();
    assert_eq!(resumed.do_final(), SHA3_256::hash(b""));
    let _ = SHAKE128::from_suspended(SHAKE128::new().suspend()).unwrap().into_squeezer();
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// Every way of making or resuming a SHA-3-family object is refused: the infallible ones panic,
/// and `from_suspended` and the KMAC keys return `status`.
pub fn assert_every_sha3_family_object_refused(status: SelfTestStatus) {
    assert!(panics(SHA3_256::new));
    assert!(panics(SHA3_224::default));
    assert!(panics(|| SHA3_512::hash(b"")));
    assert!(panics(SHAKE128::new));
    assert!(panics(|| SHAKE256::xof(b"", 16)));
    assert!(panics(|| CSHAKE128::new(b"", b"S")));
    assert!(panics(|| TupleHash256::<32>::new(b"")));
    assert!(panics(|| ParallelHash128::<32>::new(NonZeroUsize::new(8).unwrap(), b"")));
    assert_eq!(
        SHA3_256::from_suspended(suspended_sha3_256_state()).err(),
        Some(SuspendableError::SelfTestNotPassed(status))
    );
    assert_eq!(kmac_key().err(), Some(MACError::SelfTestNotPassed(status)));
    assert_eq!(kmacxof().err(), Some(MACError::SelfTestNotPassed(status)));
}
