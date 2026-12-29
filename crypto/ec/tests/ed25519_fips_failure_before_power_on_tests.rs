//! With the `fips` feature: a module that entered the error state before Ed25519 was self-tested
//! never runs the Ed25519 self-test, neither when asked to nor on the first use of Ed25519, and
//! refuses every Ed25519 and Ed25519ph service. Its own test binary, as the error state is
//! process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_ec::ed25519::{self_test, self_test_status};
use module_gate_common::ed25519;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    ed25519::assert_nothing_is_made();
    // The refusal names Ed25519, not the SHA-512 self-test it would have run first.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::Ed25519, SelfTestStatus::Failed))
    );
    ed25519::assert_nothing_is_made();
}
