//! With the `fips` feature: the gate of an HMAC key and of an HKDF derivation runs the
//! underlying hash's own self-test, after its own, so that a refusal by the hash is the call's
//! error and not the hash constructor's panic. Shown by calls that fail for another reason after
//! the gate and before any hash exists: the hash's family has still passed its self-test, and the
//! other families are untouched. One test in its own binary, as the statuses are process-global.

use bouncycastle_core::errors::{KDFError, KeyMaterialError, MACError};
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::hkdf::HKDF;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha1::{self, SHA1};
use bouncycastle_digest::sha2::{SHA224, SHA384, sha256_self_test_status, sha512_self_test_status};
use bouncycastle_digest::sha3::{self, SHA3_512};

/// The four hash self-test statuses: SHA-256, SHA-512, SHA-3, SHA-1.
fn statuses() -> [SelfTestStatus; 4] {
    [
        sha256_self_test_status(),
        sha512_self_test_status(),
        sha3::self_test_status(),
        sha1::self_test_status(),
    ]
}

#[test]
fn the_gates_run_the_hash_self_test() {
    use SelfTestStatus::{NotRun, Passed};
    assert_eq!(statuses(), [NotRun, NotRun, NotRun, NotRun]);

    // A key typed as something other than a MAC key is refused after the gate, before a hash is
    // made.
    let not_a_mac_key =
        KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::CryptographicRandom).unwrap();
    let refused = HMACKey::<SHA3_512>::from_key_material(&not_a_mac_key);
    assert!(matches!(
        refused,
        Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    assert_eq!(statuses(), [NotRun, NotRun, Passed, NotRun]);

    let refused = HMACKey::<SHA224>::from_key_material(&not_a_mac_key);
    assert!(matches!(
        refused,
        Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    assert_eq!(statuses(), [Passed, NotRun, Passed, NotRun]);

    let refused = HMACKey::<SHA1>::from_key_material(&not_a_mac_key);
    assert!(matches!(
        refused,
        Err(MACError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    assert_eq!(statuses(), [Passed, NotRun, Passed, Passed]);

    // A derivation from no keys is refused after the gate, before HKDF makes its HMAC key.
    let mut out = KeyMaterial::<32>::new();
    let refused = HKDF::<SHA384>::new().derive_key_from_multiple_out(&[], b"", 32, &mut out);
    assert!(matches!(refused, Err(KDFError::InvalidLength(_))));
    assert_eq!(statuses(), [Passed, Passed, Passed, Passed]);
    assert_eq!(error_state(), None);
}
