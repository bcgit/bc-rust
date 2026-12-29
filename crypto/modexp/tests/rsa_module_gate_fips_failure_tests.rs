//! With the `fips` feature: a self-test failure puts the module in the error state, which refuses
//! every new RSA service, stops the keys and workers that already exist, and cannot be left:
//! AS03.07 (quoted in the `bouncycastle-fips` crate docs) has no exception for a service that is
//! not an approved one. Its own test binary, as the error state is process-global and permanent.

mod rsa_module_gate_common;

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use rsa_module_gate_common::{
    assert_every_made_key_has_stopped, assert_every_worker_stops, assert_no_service_is_made,
    make_every_service,
};

#[test]
fn a_failure_stops_new_and_existing_services_for_good() {
    let made = make_every_service();

    // Every worker is made before the failure, and has stopped after it.
    assert_every_worker_stops(&made, || enter_error_state(SelfTestedAlgorithm::AES));

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_no_service_is_made();
    assert_every_made_key_has_stopped(&made);
    // Nothing takes the module out of the error state, so asking again changes nothing.
    assert_no_service_is_made();
    assert_every_made_key_has_stopped(&made);
}
