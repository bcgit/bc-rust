//! HMAC_DRBG's self-test runs SHA-256's first, and a failure there is its own: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="sha256"'` the SHA-256 self-test fails on its known
//! answers, so `hmac_drbg_self_test` returns the error naming SHA-256 and runs no HMAC_DRBG known
//! answer. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="sha256"' cargo test -p bouncycastle-rng
//! --features fips --test hmac_drbg_fips_sha256_corrupt_kat_tests`. Its own test binary, as the error
//! state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "sha256")]

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::sha2::sha256_self_test_status;
use bouncycastle_rng::{hmac_drbg_self_test, hmac_drbg_self_test_status};
use fips_helpers::assert_every_hmac_drbg_constructor_refused;

#[test]
fn a_failure_of_the_sha256_self_test_is_the_hmac_drbg_self_test_s() {
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    assert_eq!(
        hmac_drbg_self_test(),
        Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::SHA256))
    );
    // The module is in the error state over SHA-256, not over HMAC_DRBG, whose known answers were
    // not reached.
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SHA256));
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::Failed);

    // Again, the cell refuses by itself, and no HMAC_DRBG is made.
    assert_eq!(
        hmac_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::HMAC_DRBG, SelfTestStatus::Failed))
    );
    assert_every_hmac_drbg_constructor_refused();
}
