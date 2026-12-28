//! With the `fips` feature: a schedule from raw bytes (`AES128Internal::new_from_raw_key`) as the
//! first use of AES runs the AES self-test before it is made. Its own test binary, as the
//! self-test status is process-global.

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::aes::self_test_status;

#[test]
fn a_raw_key_on_first_use_runs_the_self_test() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    let _aes = AES128Internal::new_from_raw_key(&[0u8; 16]).expect("the self-test passes");
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
