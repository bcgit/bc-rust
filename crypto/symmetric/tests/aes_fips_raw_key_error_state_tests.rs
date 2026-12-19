//! With the `fips` feature: in the module error state no schedule is made from raw bytes
//! (`AES128Internal::new_from_raw_key`), which panics, having no error to return. Its own test
//! binary, as the error state is process-global and permanent.

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, enter_error_state};
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::aes::self_test_status;

#[test]
#[should_panic(expected = "AES cannot be used")]
fn a_raw_key_in_the_error_state_is_refused() {
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    let _aes = AES128Internal::new_from_raw_key(&[0u8; 16]);
}
