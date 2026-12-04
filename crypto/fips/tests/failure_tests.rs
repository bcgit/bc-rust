//! After a self-test failure: neither entry point runs anything or clears it, every call names
//! the algorithm whose failure entered the error state, every self-tested algorithm reports
//! `Failed`, and neither AES nor three-key Triple-DES makes a key. A failing known-answer test
//! enters the error state through `bouncycastle_core::fips`, as this test does directly, naming
//! its algorithm.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{enter_error_state, error_state};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestError, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests,
    run_self_tests, self_test_status,
};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::{KEY_LEN, TDES3Key};

#[test]
fn one_failure_stops_the_module_until_restart() {
    assert_eq!(power_on_self_tests(), Ok(()));

    // AES's failure stops Triple-DES too: the error state is module-wide.
    let failed = SelfTestedAlgorithm::AES;
    enter_error_state(failed);
    assert_eq!(error_state(), Some(failed));

    let expected = Err(SelfTestError::NotPassed(failed, SelfTestStatus::Failed));
    assert_eq!(run_self_tests(), expected);
    assert_eq!(power_on_self_tests(), expected);
    assert_eq!(run_self_tests(), expected);
    assert!(SELF_TESTED.iter().all(|a| self_test_status(*a) == SelfTestStatus::Failed));

    let refused = Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed));
    let aes = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    assert_eq!(AES128Key::<GCM>::from_key_material(&aes).err(), refused);
    let bytes: [u8; KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let tdes = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a 24-byte symmetric cipher key");
    assert_eq!(TDES3Key::<CBC<PKCS7>>::from_key_material(&tdes).err(), refused);
}
