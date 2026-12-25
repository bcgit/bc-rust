//! The scenario of `mldsa_fips_failure_before_power_on_tests` and
//! `mldsa_lowmemory_fips_failure_before_power_on_tests`, over the binary's `form`.

use crate::form::{ALGORITHM, self_test, self_test_status};
use crate::mldsa_fips_common::{
    assert_every_service_refused, assert_private_key_encoding_refused, keys_made_without_a_gate,
};
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};

#[test]
fn a_failure_before_first_use_refuses_mldsa_without_running_its_self_test() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);

    let keys = keys_made_without_a_gate();
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    assert_eq!(self_test(), Err(SelfTestError::NotPassed(ALGORITHM, SelfTestStatus::Failed)));
    assert_private_key_encoding_refused(&keys.sk);
    // The cause is still the one that entered the state: nothing ran to fail after it.
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
}
