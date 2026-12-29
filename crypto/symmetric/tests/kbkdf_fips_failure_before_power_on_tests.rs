//! With the `fips` feature: a module that entered the error state before the KDFs were self-tested
//! never runs the KBKDF self-test, neither when asked to nor on the first derivation, nor the
//! SHA-256 and HMAC ones it runs first, and no KDF it gates ever derives. Its own test binary, as
//! the error state is process-global and permanent.

#[path = "kbkdf_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_symmetric::kbkdf::{self_test, self_test_status};
use fips_helpers::assert_every_gated_kdf_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_every_gated_kdf_refused(SelfTestStatus::Failed);
    // The refusal names KBKDF, not SHA-256 or HMAC, whose self-tests come first.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::KBKDF, SelfTestStatus::Failed))
    );
    assert_every_gated_kdf_refused(SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
}
