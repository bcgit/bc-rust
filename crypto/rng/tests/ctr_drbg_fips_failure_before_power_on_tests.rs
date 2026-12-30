//! With the `fips` feature: a module that entered the error state before CTR_DRBG was
//! self-tested never runs the CTR_DRBG self-test, neither when asked to nor on the first DRBG
//! created, and never makes a CTR_DRBG. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_rng::{ctr_drbg_self_test, ctr_drbg_self_test_status};
use fips_helpers::assert_every_ctr_drbg_constructor_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_every_ctr_drbg_constructor_refused();
    // The refusal names CTR_DRBG, not the AES self-test it would have run first.
    assert_eq!(
        ctr_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::CTR_DRBG, SelfTestStatus::Failed))
    );
    assert_every_ctr_drbg_constructor_refused();
}
