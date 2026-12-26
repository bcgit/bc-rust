//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is the
//! only one a test outside the crate can force; the unit tests in the module's `self_test` check
//! that a wrong answer fails the KAT and that a failed pair-wise consistency test enters the error
//! state -- refuses every service of `pqc::mlkem_lowmemory`, stops the workers that already exist,
//! and cannot be left by re-running. Its own test binary, as the error state is process-global and
//! permanent.

#[path = "mlkem_lowmemory_fips_common/mod.rs"]
mod mlkem_lowmemory_fips_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_pqc::mlkem_lowmemory::{
    MLKEM512SeedPrivateKeyExpanded, self_test, self_test_status,
};
use mlkem_lowmemory_fips_common::{
    assert_every_service_refused, assert_expanded_key_refused, assert_private_key_encoding_refused,
    assert_ungated_services_run, assert_workers_stopped, keys, workers,
};

#[test]
fn a_failure_stops_new_and_existing_mlkem_for_good() {
    assert_eq!(self_test(), Ok(()));
    let keys = keys();
    // Workers made while the module admits them.
    let made = workers(&keys);
    let esk = MLKEM512SeedPrivateKeyExpanded::from(&keys.sk);
    let shown = format!("{:?} {} {:?}", keys.sk, keys.sk, keys.pk());

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::MLKEMLowMemory, SelfTestStatus::Failed))
    );
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    assert_expanded_key_refused(&esk, SelfTestStatus::Failed);
    // A private key made before the failure is not written out.
    assert_private_key_encoding_refused(&keys.sk);
    // The workers made before the failure give nothing more.
    assert_workers_stopped(&made, &keys.ct, SelfTestStatus::Failed);
    // Keys are still copied, compared and printed, and a public key encoded: none runs ML-KEM
    // or a hash, a public key showing the identifier it held before the failure.
    assert_ungated_services_run(&keys);
    assert_eq!(format!("{:?} {} {:?}", keys.sk, keys.sk, keys.pk()), shown);
}
