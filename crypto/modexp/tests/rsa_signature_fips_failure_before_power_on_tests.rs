//! With the `fips` feature: a module that entered the error state before RSA was self-tested never
//! runs the RSA self-test, neither when asked to nor on the first use of an RSA signature, and
//! makes and verifies none. Its own test binary, as the error state is process-global and
//! permanent.

mod rsa_module_gate_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_modexp::rsa::{self_test, self_test_status};
use rsa_module_gate_common::assert_no_signature_service_is_made;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_no_signature_service_is_made();
    // The refusal names RSA, not the SHA-256 self-test it would have run first.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::RSA, SelfTestStatus::Failed))
    );
    assert_no_signature_service_is_made();
}
