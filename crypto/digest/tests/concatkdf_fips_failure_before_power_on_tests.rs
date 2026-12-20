//! With the `fips` feature: a module that entered the error state before the one-step KDF was
//! self-tested never runs its self-test, neither when asked to nor on the first derivation, and
//! the KDF over SHA-2 or SHA-3 never derives. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_digest::concatkdf::{self_test, self_test_status};
use fips_helpers::assert_every_gated_concatkdf_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_every_gated_concatkdf_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ConcatKDF, SelfTestStatus::Failed))
    );
    assert_every_gated_concatkdf_refused(SelfTestStatus::Failed);
}
