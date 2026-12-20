//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `concatkdf::self_test` check
//! that a wrong answer fails the one-step KDF KAT -- puts the module in the error state, which refuses
//! every derivation of the KDF over SHA-2 or SHA-3, a held instance's included, and cannot be left by
//! re-running. Its own test binary, as the error state is process-global and permanent.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::concatkdf::{ConcatKDF_SHA256, self_test, self_test_status};
use fips_helpers::{assert_every_gated_concatkdf_refused, ikm, stale};

#[test]
fn a_failure_stops_every_derivation_for_good() {
    assert_eq!(self_test(), Ok(()));
    let held = ConcatKDF_SHA256::new();
    let mut out = stale();
    assert_eq!(held.derive_key_out(&ikm(), b"info", 32, &mut out), Ok(32));

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_gated_concatkdf_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ConcatKDF, SelfTestStatus::Failed))
    );
    assert_every_gated_concatkdf_refused(SelfTestStatus::Failed);

    // The instance made before the failure derives nothing more, and leaves nothing behind.
    let mut out = stale();
    assert_eq!(
        held.derive_key_out(&ikm(), b"info", 32, &mut out),
        Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(out.key_len(), 0);
}
