//! With the `fips` feature: a module that entered the error state before ECDSA was self-tested
//! never runs the ECDSA self-test, neither when asked to nor on the first use of ECDSA, and
//! refuses every ECDSA service of the module, key generation and the public key under a hash
//! outside it included, and signing and verifying under such a hash with them. Its own test
//! binary, as the error state is process-global and permanent.

#[path = "ecdsa_fips_common/mod.rs"]
mod ecdsa_fips_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_ec::ecdsa::{self_test, self_test_status};
use ecdsa_fips_common::{
    assert_every_service_refused, assert_outside_the_module_refused,
    assert_private_key_encoding_refused,
};

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either.
    assert_every_service_refused(SelfTestStatus::Failed);
    // The refusal names ECDSA, not the SHA-256 or HMAC self-test it would have run first.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ECDSA, SelfTestStatus::Failed))
    );
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_private_key_encoding_refused();
    assert_outside_the_module_refused();
}
