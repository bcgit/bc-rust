//! With the `fips` feature: the gate of a one-step (ConcatKDF) or ANSI X9.63 KDF derivation runs
//! the underlying hash's own self-test, after its own, so that a refusal by the hash is the
//! call's error and not the hash constructor's panic. Shown by derivations that fail for another
//! reason after the gate and before any hash exists: the hash's family has still passed its
//! self-test, and the other families are untouched. One test in its own binary, as the statuses
//! are process-global.

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::concatkdf::ConcatKDF;
use bouncycastle_digest::sha2::{
    SHA224, SHA512_256, sha256_self_test_status, sha512_self_test_status,
};
use bouncycastle_digest::sha3::{self, SHA3_384};
use bouncycastle_digest::x963kdf::X963KDF;

/// The three hash self-test statuses: SHA-256, SHA-512, SHA-3.
fn statuses() -> [SelfTestStatus; 3] {
    [sha256_self_test_status(), sha512_self_test_status(), sha3::self_test_status()]
}

/// A derivation from no keys, which is refused after the gate and before a hash is made.
fn no_keys(kdf: &dyn KDF) {
    let mut out = KeyMaterial::<32>::new();
    let refused = kdf.derive_key_from_multiple_out(&[], b"", 32, &mut out);
    assert!(matches!(refused, Err(KDFError::InvalidLength(_))), "{refused:?}");
}

#[test]
fn the_gates_run_the_hash_self_test() {
    use SelfTestStatus::{NotRun, Passed};
    assert_eq!(statuses(), [NotRun, NotRun, NotRun]);
    no_keys(&X963KDF::<SHA224>::new());
    assert_eq!(statuses(), [Passed, NotRun, NotRun]);
    no_keys(&ConcatKDF::<SHA512_256>::new());
    assert_eq!(statuses(), [Passed, Passed, NotRun]);
    no_keys(&ConcatKDF::<SHA3_384>::new());
    assert_eq!(statuses(), [Passed, Passed, Passed]);
    assert_eq!(error_state(), None);
}
