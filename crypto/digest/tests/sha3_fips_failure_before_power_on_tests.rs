//! With the `fips` feature: a module that entered the error state before SHA-3 was self-tested
//! never runs the SHA-3 self-test, neither when asked to nor on the first use of a function, and
//! never makes or resumes a SHA-3-family object. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "sha3_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_digest::sha3::{self_test, self_test_status};
use fips_helpers::assert_every_sha3_family_object_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either, and a well-formed suspended state is not
    // resumed.
    assert_every_sha3_family_object_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA3, SelfTestStatus::Failed))
    );
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
}
