//! With the `fips` feature: in a module that entered the error state before `pqc::mlkem_lowmemory`
//! was ever used, the first use is refused and runs no self-test. (The public key the test
//! holds was decoded before the failure, which ran SHA-3's self-test for its hash.) Its own
//! test binary, as the error state is process-global and permanent.

#[path = "mlkem_lowmemory_fips_common/mod.rs"]
mod mlkem_lowmemory_fips_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_pqc::mlkem_lowmemory::{self_test, self_test_status};
use mlkem_lowmemory_fips_common::{
    assert_every_service_refused, assert_private_key_encoding_refused, keys_made_without_mlkem,
};

#[test]
fn a_failure_before_first_use_refuses_mlkem_without_running_its_self_test() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    let keys = keys_made_without_mlkem();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::MLKEMLowMemory, SelfTestStatus::Failed))
    );
    assert_private_key_encoding_refused(&keys.sk);
    // The cause is still the one that entered the state: nothing ran to fail after it.
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
}
