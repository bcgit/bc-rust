//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="ctr_drbg"'` the compiled-in CTR_DRBG outputs are
//! wrong, so the first use of CTR_DRBG runs its self-test, which fails on the comparison itself.
//! Nothing here calls `enter_error_state` or a self-test: the gate does. Empty without that
//! `cfg`; run it with `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="ctr_drbg"' cargo test -p
//! bouncycastle-rng --features fips --test ctr_drbg_fips_corrupt_kat_tests`. Its own test
//! binary, as the error state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "ctr_drbg")]

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_rng::{CTRDRBG_AES128, ctr_drbg_self_test, ctr_drbg_self_test_status};
use bouncycastle_symmetric::aes;
use fips_helpers::{
    assert_every_constructor_refused, assert_every_ctr_drbg_constructor_refused, panic_message,
};

#[test]
fn the_first_ctr_drbg_fails_the_self_test_and_stops_the_module() {
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first DRBG asked for runs the self-test, which generates bits other than the
    // (corrupted) known answer.
    let message = panic_message(CTRDRBG_AES128::new_from_os).expect("no DRBG is made");
    assert!(message.contains("CTR_DRBG cannot be used"), "{message}");
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::CTR_DRBG));
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Failed);

    // No CTR_DRBG is made by any constructor, and the self-test does not run again.
    assert_every_ctr_drbg_constructor_refused();
    assert_eq!(
        ctr_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::CTR_DRBG, SelfTestStatus::Failed))
    );

    // The module is in the error state: AES, which passed its own self-test on the way, SHA-512
    // and Hash_DRBG are refused.
    assert_eq!(aes::self_test_status(), SelfTestStatus::Failed);
    assert!(panic_message(SHA512::new).is_some());
    assert_every_constructor_refused();
}
