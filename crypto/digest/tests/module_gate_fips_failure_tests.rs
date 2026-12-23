//! With the `fips` feature: a self-test failure puts the module in the error state, which refuses
//! every new service that has no self-test of its own, stops the ones that already exist, and
//! cannot be left: AS03.07 (quoted in the `bouncycastle-fips` crate docs) has no exception for a
//! service that is not an approved one. Its own test binary, as the error state is
//! process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{
    SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_digest::integrity::{module_gate, require_module_gate};
use bouncycastle_digest::sm3::SM3;
use module_gate_common::{
    assert_every_made_service_has_stopped, assert_every_worker_has_stopped,
    assert_no_service_is_made, make_every_service, make_workers, panic_message,
};

#[test]
fn a_failure_stops_new_and_existing_services_for_good() {
    assert_eq!(module_gate(), Ok(()));
    require_module_gate("a service");
    let made = make_every_service();
    let workers = make_workers(&made);
    let suspended = made.suspended;

    enter_error_state(SelfTestedAlgorithm::AES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(module_gate(), Err(SelfTestStatus::Failed));
    // The panic names the service and the algorithm whose failure entered the error state.
    assert_eq!(
        panic_message(|| require_module_gate("a service")),
        "a service cannot be used: the module is in the FIPS 140-3 error state since the AES \
         self-test failed"
    );
    assert_eq!(
        panic_message(SM3::new),
        "SM3 cannot be used: the module is in the FIPS 140-3 error state since the AES \
         self-test failed"
    );
    assert_no_service_is_made(&suspended);
    assert_every_worker_has_stopped(workers);
    assert_every_made_service_has_stopped(made);
    // Nothing takes the module out of the error state, so asking again changes nothing.
    assert_eq!(module_gate(), Err(SelfTestStatus::Failed));
    assert_no_service_is_made(&suspended);
}
