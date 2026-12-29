//! With the `fips` feature: a self-test failure after RSASVE has been used -- another algorithm's, the
//! only one a test outside the crate can force -- refuses every RSASVE service, stops the
//! workers and keys that already exist, and cannot be left by re-running. Its own test binary, as
//! the error state is process-global and permanent.

mod rsa_module_gate_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_modexp::rsa::{self_test, self_test_status};
use rsa_module_gate_common::{
    assert_every_made_key_has_stopped, assert_every_worker_stops, assert_no_rsasve_service_is_made,
    make_every_service,
};

#[test]
fn a_failure_stops_new_and_existing_rsasve_for_good() {
    let made = make_every_service();
    assert_eq!(self_test_status(), SelfTestStatus::Passed);

    assert_every_worker_stops(&made, || enter_error_state(SelfTestedAlgorithm::AES));

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_no_rsasve_service_is_made();
    assert_every_made_key_has_stopped(&made);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::RSA, SelfTestStatus::Failed))
    );
    assert_no_rsasve_service_is_made();
}
