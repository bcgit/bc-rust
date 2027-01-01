//! With the `fips` feature: in a module that entered the error state before LMS was ever used,
//! the first use is refused and runs no self-test, LMS's or its hashes'. Its own test binary, as
//! the error state is process-global and permanent.

mod lms_fips_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_pqc::lms::{self_test, self_test_status};
use lms_fips_common::{assert_every_service_refused, ungated, vectors};

#[test]
fn a_failure_before_first_use_refuses_lms_without_running_its_self_test() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::LMS, SelfTestStatus::Failed))
    );
    // The cause is still the one that entered the state: nothing ran to fail after it.
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    // A key is still read, written and printed.
    for vector in vectors() {
        ungated(&vector);
    }
}
