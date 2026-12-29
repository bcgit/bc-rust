//! With the `fips` feature: a module that entered the error state before any RSA service was used
//! makes none. Its own test binary, as the error state is process-global and permanent.

mod rsa_module_gate_common;

use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use rsa_module_gate_common::assert_no_service_is_made;

#[test]
fn power_on_in_the_error_state_makes_no_service() {
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_no_service_is_made();
}
