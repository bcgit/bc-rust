//! With the `fips` feature: a module that entered the error state before Ascon was self-tested
//! never runs the Ascon self-tests, neither when asked to nor on the first use of a hash or key,
//! and never makes or resumes an Ascon hash or XOF, or makes an Ascon-AEAD128 key. Its own test
//! binary, as the error state is process-global and permanent.

#[path = "ascon_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_symmetric::ascon::{
    aead_self_test, aead_self_test_status, hash_self_test, hash_self_test_status,
};
use fips_helpers::{assert_every_aead_key_refused, assert_every_ascon_hash_object_refused};

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(hash_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(aead_self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(hash_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(aead_self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-tests either, and a well-formed suspended state is not
    // resumed: each `from_suspended` returns `SuspendableError::SelfTestNotPassed(Failed)`.
    assert_every_ascon_hash_object_refused();
    assert_every_aead_key_refused(SelfTestStatus::Failed);
    assert_eq!(
        hash_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::AsconHash, SelfTestStatus::Failed))
    );
    assert_eq!(
        aead_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::AsconAEAD, SelfTestStatus::Failed))
    );
    assert_eq!(hash_self_test_status(), SelfTestStatus::Failed);
}
