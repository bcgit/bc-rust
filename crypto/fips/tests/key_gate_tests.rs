//! Through this crate, AES and three-key Triple-DES keys can be made without calling
//! `power_on_self_tests` first: the first key of each algorithm runs that algorithm's self-test,
//! and only that one. `power_on_self_tests` then runs only what has not passed, and keys stay
//! available through an on-demand re-run; two-key Triple-DES, outside the self-tests, is never
//! gated. One test, since the statuses are process-global.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::error_state;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial128, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests, run_self_tests,
    self_test_status,
};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::{KEY_LEN, TDES2Key, TDES3Key};

fn aes_key() -> Result<AES128Key<GCM>, SymmetricCipherError> {
    let material = KeyMaterial128::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    AES128Key::<GCM>::from_key_material(&material)
}

/// A three-key bundle: three distinct, non-weak DEA keys.
fn tdes3_key() -> Result<TDES3Key<CBC<PKCS7>>, SymmetricCipherError> {
    let bytes: [u8; KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let material = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a 24-byte symmetric cipher key");
    TDES3Key::<CBC<PKCS7>>::from_key_material(&material)
}

/// A two-key bundle, decryption only.
fn tdes2_key() -> Result<TDES2Key<CBC<PKCS7>>, SymmetricCipherError> {
    let bytes: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    let material = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    TDES2Key::<CBC<PKCS7>>::from_key_material(&material)
}

#[test]
fn this_build_self_tests_aes_then_tdes() {
    assert_eq!(SELF_TESTED, &[SelfTestedAlgorithm::AES, SelfTestedAlgorithm::TDES]);
}

#[test]
fn keys_on_first_use_then_power_on_runs_the_rest() {
    for algorithm in SELF_TESTED {
        assert_eq!(self_test_status(*algorithm), SelfTestStatus::NotRun, "{algorithm:?}");
    }
    assert!(tdes2_key().is_ok(), "two-key TDEA is outside the self-tests");
    assert_eq!(self_test_status(SelfTestedAlgorithm::TDES), SelfTestStatus::NotRun);

    // The first AES key runs the AES self-test, and not Triple-DES's.
    assert!(aes_key().is_ok());
    assert_eq!(self_test_status(SelfTestedAlgorithm::AES), SelfTestStatus::Passed);
    assert_eq!(self_test_status(SelfTestedAlgorithm::TDES), SelfTestStatus::NotRun);

    // Power-on runs what has not passed yet.
    assert_eq!(power_on_self_tests(), Ok(()));
    assert_eq!(error_state(), None);
    for algorithm in SELF_TESTED {
        assert_eq!(self_test_status(*algorithm), SelfTestStatus::Passed, "{algorithm:?}");
    }
    assert!(aes_key().is_ok());
    assert!(tdes3_key().is_ok());

    assert_eq!(run_self_tests(), Ok(()));
    assert!(aes_key().is_ok());
    assert!(tdes3_key().is_ok());
    assert!(tdes2_key().is_ok());
}
