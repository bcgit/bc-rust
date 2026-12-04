//! A failure before the Triple-DES self-test has run: the self-test refuses to run, its status
//! reads `Failed`, and no three-key key can be made. Its own binary, as the error state is
//! process-global and permanent. (A wrong known answer is checked by the unit test in
//! `src/tdes/self_test.rs`, which can corrupt the answers.)

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_symmetric::modes::CBC;
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::{KEY_LEN, TDES3Key, self_test, self_test_status};

#[test]
fn the_error_state_before_power_on_refuses_the_self_test_and_every_key() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);

    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::TDES, SelfTestStatus::Failed))
    );
    let bytes: [u8; KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let material = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap();
    assert_eq!(
        TDES3Key::<CBC<PKCS7>>::from_key_material(&material).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
}
