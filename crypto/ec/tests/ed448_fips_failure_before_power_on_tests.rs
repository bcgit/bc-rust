//! With the `fips` feature: a module that entered the error state before Ed448 was self-tested
//! never runs the Ed448 self-test, neither when asked to nor on the first use of Ed448, and
//! refuses every Ed448 and Ed448ph service. Its own test binary, as the error state is
//! process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_ec::ed448::{self_test, self_test_status};
use module_gate_common::ed448;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    ed448::assert_nothing_is_made();
    // The refusal names Ed448, not the SHA-3 self-test it would have run first.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::Ed448, SelfTestStatus::Failed))
    );
    ed448::assert_nothing_is_made();
}
