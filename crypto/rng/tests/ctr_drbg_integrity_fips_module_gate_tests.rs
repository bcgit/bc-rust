//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first CTR_DRBG asked for, which has no self-test
//! of its own, runs the software integrity test, which fails, so that none is made. Empty without
//! the `cfg`; run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test
//! -p bouncycastle-rng --features fips --test ctr_drbg_integrity_fips_module_gate_tests`. Its own
//! test binary, as the error state is process-global.

#![cfg(bouncycastle_fips_integrity)]

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{CTRDRBG_AES128, CTRDRBG_AES256, CTRDRBG_AES256_NoDF};
use fips_helpers::panic_message;

#[test]
fn an_unwritten_slot_fails_before_any_ctr_drbg() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    let refused = Some(format!("CTR_DRBG cannot be used: {}", integrity::FAILURE_HELP));
    assert_eq!(panic_message(CTRDRBG_AES128::new_from_os), refused);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    assert_eq!(panic_message(CTRDRBG_AES256::new_from_os), refused);
    assert_eq!(panic_message(CTRDRBG_AES128::default), refused);
    assert_eq!(panic_message(CTRDRBG_AES256::default), refused);
    assert_eq!(panic_message(CTRDRBG_AES128::new_uninitialized), refused);
    assert_eq!(panic_message(CTRDRBG_AES256::new_uninitialized), refused);
    assert_eq!(panic_message(CTRDRBG_AES256_NoDF::new_uninitialized), refused);
}
