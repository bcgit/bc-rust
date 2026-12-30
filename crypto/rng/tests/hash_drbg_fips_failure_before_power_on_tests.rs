//! With the `fips` feature: a module that entered the error state before Hash_DRBG was
//! self-tested never runs the Hash_DRBG self-test, neither when asked to nor on the first DRBG
//! created, and never makes a Hash_DRBG. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_rng::{hash_drbg_self_test, hash_drbg_self_test_status};
use fips_helpers::assert_every_constructor_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(hash_drbg_self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(hash_drbg_self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_every_constructor_refused();
    // The refusal names Hash_DRBG, not the SHA-256 self-test it would have run first.
    assert_eq!(
        hash_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::Hash_DRBG, SelfTestStatus::Failed))
    );
    assert_every_constructor_refused();
}
