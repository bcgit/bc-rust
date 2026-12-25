//! The scenario of `mldsa_fips_failure_tests` and `mldsa_lowmemory_fips_failure_tests`, over the
//! binary's `form`.

use crate::form::{ALGORITHM, self_test, self_test_status};
use crate::mldsa_fips_common::{
    assert_every_service_refused, assert_private_key_encoding_refused, assert_ungated_services_run,
    assert_workers_stopped, keys, workers,
};
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};

#[test]
fn a_failure_stops_new_and_existing_mldsa_for_good() {
    assert_eq!(self_test(), Ok(()));
    let keys = keys();
    // Two of each worker, made while the module admits them: one for the update, one for the
    // final.
    let (first, second) = (workers(&keys), workers(&keys));
    let show = || format!("{:?} {} {:?} {}", keys.pk, keys.pk, keys.sk, keys.sk);
    let shown = show();
    assert!(!shown.contains("(no key)"), "{shown}");

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(self_test(), Err(SelfTestError::NotPassed(ALGORITHM, SelfTestStatus::Failed)));
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    // A private key made before the failure is not written out.
    assert_private_key_encoding_refused(&keys.sk);
    // The keys are still copied, compared and printed, and a public key decoded and encoded:
    // none of it runs a hash or asks a gate.
    assert_ungated_services_run(&keys);
    assert_eq!(show(), shown);
    // The workers made before the failure take no data and produce nothing more.
    assert_workers_stopped(first, second, &keys, "Triple-DES");
}
