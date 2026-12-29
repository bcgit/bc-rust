//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's Ed25519
//! `self_test` module check that a wrong answer fails the Ed25519 KAT and that a failed pair-wise
//! consistency test enters the error state -- refuses every Ed25519 and Ed25519ph service, stops
//! the signers, verifiers and keys that already exist, and cannot be left by re-running. Its own
//! test binary, as the error state is process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_ec::ed25519::{self_test, self_test_status};
use module_gate_common::ed25519;

#[test]
fn a_failure_stops_new_and_existing_ed25519_for_good() {
    assert_eq!(self_test(), Ok(()));
    let made = ed25519::make();

    // The workers made before the failure take no data and produce nothing more.
    ed25519::assert_workers_stop(&made, || enter_error_state(SelfTestedAlgorithm::AES));

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    ed25519::assert_nothing_is_made();
    ed25519::assert_made_keys_have_stopped(&made);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::Ed25519, SelfTestStatus::Failed))
    );
    ed25519::assert_nothing_is_made();
    ed25519::assert_made_keys_have_stopped(&made);
}
