//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first HMAC_DRBG asked for starts HMAC_DRBG's
//! self-test, which runs the software integrity test before its own known answer. That fails, so
//! no HMAC_DRBG is made, and the error state names the integrity test. Empty without the `cfg`;
//! run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-rng
//! --features fips --test hmac_drbg_integrity_fips_gate_tests`. Its own test binary, as the error
//! state is process-global.

#![cfg(bouncycastle_fips_integrity)]

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity;
use bouncycastle_rng::{HMACDRBG_SHA256, hmac_drbg_self_test_status};
use fips_helpers::{assert_every_hmac_drbg_constructor_refused, panic_message};

#[test]
fn an_unwritten_slot_fails_before_any_hmac_drbg() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    let message = panic_message(HMACDRBG_SHA256::new_from_os).expect("no DRBG is made");
    assert!(message.starts_with("HMAC_DRBG cannot be used"), "{message}");
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::Failed);

    assert_every_hmac_drbg_constructor_refused();
}
