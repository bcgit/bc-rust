//! With the `fips` feature: a module that entered the error state before RSA was self-tested makes no
//! RSASVE service, and its first use does not run the self-test. Its own test binary, as the
//! error state is process-global and permanent.

mod rsa_module_gate_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_modexp::rsa::{self_test, self_test_status};
use rsa_module_gate_common::assert_no_rsasve_service_is_made;

#[test]
fn rsasve_is_refused_in_the_error_state() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_no_rsasve_service_is_made();
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::RSA, SelfTestStatus::Failed))
    );
}
