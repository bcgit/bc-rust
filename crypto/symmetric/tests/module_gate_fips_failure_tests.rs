//! With the `fips` feature: a self-test failure puts the module in the error state, which refuses
//! every new service of this crate that has no self-test of its own, stops the ones that already
//! exist, and cannot be left: AS03.07 (quoted in the `bouncycastle-fips` crate docs) has no
//! exception for a service that is not an approved one. Its own test binary, as the error state
//! is process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_symmetric::poly1305::hazmat::key_from_bytes;
use module_gate_common::{
    assert_every_made_service_has_stopped, assert_every_stateless_service_runs,
    assert_every_worker_has_stopped, assert_modes_over_a_foreign_cipher_stop,
    assert_no_service_is_made, make_every_service, make_workers, panic_message,
};

#[test]
fn a_failure_stops_new_and_existing_services_for_good() {
    let made = make_every_service();
    let workers = make_workers(&made);
    assert_every_stateless_service_runs();

    // The module's modes over a cipher from outside the crate are made and used before the
    // failure, and have stopped after it.
    assert_modes_over_a_foreign_cipher_stop(|| enter_error_state(SelfTestedAlgorithm::AES));

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    // The panic of the one constructor with no `Result` names the service and the algorithm
    // whose failure entered the error state.
    assert_eq!(
        panic_message(|| key_from_bytes(&[1; 32])),
        "Poly1305 cannot be used: the module is in the FIPS 140-3 error state since the AES \
         self-test failed"
    );
    assert_no_service_is_made();
    assert_every_worker_has_stopped(workers);
    assert_every_made_service_has_stopped(&made);
    // Nothing takes the module out of the error state, so asking again changes nothing.
    assert_no_service_is_made();
    assert_every_made_service_has_stopped(&made);
}
