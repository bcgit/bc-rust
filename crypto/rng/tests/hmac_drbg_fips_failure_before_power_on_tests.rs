//! With the `fips` feature: a module that entered the error state before HMAC_DRBG was
//! self-tested never runs the HMAC_DRBG self-test, neither when asked to nor on the first DRBG
//! created, and never makes an HMAC_DRBG. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_rng::{hmac_drbg_self_test, hmac_drbg_self_test_status};
use fips_helpers::assert_every_hmac_drbg_constructor_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_every_hmac_drbg_constructor_refused();
    // The refusal names HMAC_DRBG, not the SHA-256 or HMAC self-test it would have run first.
    assert_eq!(
        hmac_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::HMAC_DRBG, SelfTestStatus::Failed))
    );
    assert_every_hmac_drbg_constructor_refused();
}
