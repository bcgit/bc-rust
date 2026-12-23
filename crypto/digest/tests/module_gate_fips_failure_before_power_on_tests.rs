//! With the `fips` feature: a module that entered the error state before anything was used never
//! makes a service that has no self-test of its own, and its gate runs no self-test on the way.
//! Its own test binary, as the error state is process-global and permanent.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, enter_error_state};
use bouncycastle_digest::integrity::module_gate;
use module_gate_common::{Suspended, assert_no_service_is_made};

#[test]
fn power_on_in_the_error_state_refuses() {
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(module_gate(), Err(SelfTestStatus::Failed));
    // A suspended state from before cannot be made here, and `from_suspended` is gated before
    // it reads its input, so any bytes will do.
    assert_no_service_is_made(&Suspended::zeros());
}
