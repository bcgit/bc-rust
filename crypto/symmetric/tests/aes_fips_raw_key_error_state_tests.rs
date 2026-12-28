//! With the `fips` feature: in the module error state no schedule is made from raw bytes
//! (`AES128Internal::new_from_raw_key`). Its own test binary, as the error state is
//! process-global and permanent.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, enter_error_state};
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::aes::self_test_status;

#[test]
fn a_raw_key_in_the_error_state_is_refused() {
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        AES128Internal::new_from_raw_key(&[0u8; 16]).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
}
