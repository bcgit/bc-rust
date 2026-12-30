//! CTR_DRBG's self-test runs AES's first, and a failure there is its own: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="aes"'` the AES self-test fails on its known answers, so
//! `ctr_drbg_self_test` returns the error naming AES and runs no CTR_DRBG known answer. Empty
//! without that `cfg`; run it with `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="aes"' cargo
//! test -p bouncycastle-rng --features fips --test ctr_drbg_fips_aes_corrupt_kat_tests`. Its own
//! test binary, as the error state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "aes")]

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_rng::{ctr_drbg_self_test, ctr_drbg_self_test_status};
use bouncycastle_symmetric::aes;
use fips_helpers::assert_every_ctr_drbg_constructor_refused;

#[test]
fn a_failure_of_the_aes_self_test_is_the_ctr_drbg_self_test_s() {
    assert_eq!(aes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    assert_eq!(
        ctr_drbg_self_test(),
        Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::AES))
    );
    // The module is in the error state over AES, not over CTR_DRBG, whose known answers were
    // not reached.
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(aes::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Failed);

    // Again, the cell refuses by itself, and no CTR_DRBG is made.
    assert_eq!(
        ctr_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::CTR_DRBG, SelfTestStatus::Failed))
    );
    assert_every_ctr_drbg_constructor_refused();
}
