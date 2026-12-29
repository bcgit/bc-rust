//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's Ed448
//! `self_test` module check that a wrong answer fails the Ed448 KAT and that a failed pair-wise
//! consistency test enters the error state -- refuses every Ed448 and Ed448ph service, stops
//! the signers, verifiers and keys that already exist, and cannot be left by re-running. Its own
//! test binary, as the error state is process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_ec::ed448::{self_test, self_test_status};
use module_gate_common::ed448;

#[test]
fn a_failure_stops_new_and_existing_ed448_for_good() {
    assert_eq!(self_test(), Ok(()));
    let made = ed448::make();

    // The workers made before the failure take no data and produce nothing more.
    ed448::assert_workers_stop(&made, || enter_error_state(SelfTestedAlgorithm::AES));

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    ed448::assert_nothing_is_made();
    ed448::assert_made_keys_have_stopped(&made);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::Ed448, SelfTestStatus::Failed))
    );
    ed448::assert_nothing_is_made();
    ed448::assert_made_keys_have_stopped(&made);
}
