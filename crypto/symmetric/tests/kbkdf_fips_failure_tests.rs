//! With the `fips` feature: a self-test failure after power-on, another algorithm's, puts the
//! module in the error state, which refuses every SP 800-108 KDF and cannot be left by re-running:
//! those the KBKDF self-test gates at its gate, and the modes over an HMAC that is not approved and
//! the KDF Using KMAC at the module-wide one. `kbkdf_fips_corrupt_kat_tests` has KBKDF's own
//! failure. Its own test binary, as the error state is process-global and permanent.

#[path = "kbkdf_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_symmetric::kbkdf::{self_test, self_test_status};
use fips_helpers::{
    assert_every_gated_kdf_derives, assert_every_gated_kdf_refused, assert_every_other_kdf_derives,
    assert_every_other_kdf_refused,
};

#[test]
fn a_failure_stops_every_derivation_for_good() {
    assert_eq!(self_test(), Ok(()));
    assert_every_gated_kdf_derives();
    assert_every_other_kdf_derives();

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_gated_kdf_refused(SelfTestStatus::Failed);
    assert_every_other_kdf_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::KBKDF, SelfTestStatus::Failed))
    );
    assert_every_gated_kdf_refused(SelfTestStatus::Failed);
}
