//! With the `fips` feature: a module that entered the error state before AES was self-tested
//! never runs the AES self-test, neither when asked to nor on the first use of a key, and never
//! makes an AES key. Its own test binary, as the error state is process-global and permanent.

#[path = "aes_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_symmetric::aes::{self_test, self_test_status};
use fips_helpers::assert_every_key_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_every_key_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::AES, SelfTestStatus::Failed))
    );
    assert_every_key_refused(SelfTestStatus::Failed);
}
