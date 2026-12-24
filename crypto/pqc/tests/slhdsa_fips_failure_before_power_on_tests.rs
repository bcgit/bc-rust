//! With the `fips` feature: in a module that entered the error state before SLH-DSA was ever
//! used, the first use is refused and runs no self-test, SLH-DSA's or its hashes'. Its own test
//! binary, as the error state is process-global and permanent.

#[path = "slhdsa_fips_common/mod.rs"]
mod slhdsa_fips_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_pqc::slhdsa::{self_test, self_test_status};
use slhdsa_fips_common::{assert_every_service_refused, assert_private_key_encoding_refused};

#[test]
fn a_failure_before_first_use_refuses_slhdsa_without_running_its_self_test() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SLHDSA, SelfTestStatus::Failed))
    );
    assert_private_key_encoding_refused();
    // The cause is still the one that entered the state: nothing ran to fail after it.
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
}
