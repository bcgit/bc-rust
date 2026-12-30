//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first CTR_DRBG asked for starts CTR_DRBG's
//! self-test, which runs the software integrity test before its own known answer. That fails, so
//! no CTR_DRBG is made, and the error state names the integrity test. Empty without the `cfg`;
//! run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-rng
//! --features fips --test ctr_drbg_integrity_fips_gate_tests`. Its own test binary, as the error
//! state is process-global.

#![cfg(bouncycastle_fips_integrity)]

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity;
use bouncycastle_rng::{CTRDRBG_AES128, ctr_drbg_self_test_status};
use fips_helpers::{assert_every_ctr_drbg_constructor_refused, panic_message};

#[test]
fn an_unwritten_slot_fails_before_any_ctr_drbg() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    let message = panic_message(CTRDRBG_AES128::new_from_os).expect("no DRBG is made");
    assert!(message.starts_with("CTR_DRBG cannot be used"), "{message}");
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Failed);

    assert_every_ctr_drbg_constructor_refused();
}
