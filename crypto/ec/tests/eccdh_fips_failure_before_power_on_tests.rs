//! With the `fips` feature: a module that entered the error state before ECC CDH was self-tested
//! never runs the ECC CDH self-test, neither when asked to nor on the first use of ECC CDH, and
//! refuses every ECC CDH service of the module, and ECC CDH outside it, on secp256k1 and the SM2
//! curve, with them. Its own test binary, as the error state is process-global and permanent.

#[path = "eccdh_fips_common/mod.rs"]
mod eccdh_fips_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_ec::eccdh::{self_test, self_test_status};
use eccdh_fips_common::{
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
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ECC_CDH, SelfTestStatus::Failed))
    );
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_private_key_encoding_refused();
    assert_outside_the_module_refused();
}
