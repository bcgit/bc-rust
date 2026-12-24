//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: writing a private key out as the first use of the
//! module runs the software integrity test, which fails, so nothing is written; and no SLH-DSA
//! service is given after it, nor is the SLH-DSA self-test run. Empty without the `cfg`; run it
//! with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-pqc --features
//! fips --test slhdsa_integrity_fips_gate_tests`. Its own test binary, as the error state is
//! process-global.

#![cfg(bouncycastle_fips_integrity)]

#[path = "slhdsa_fips_common/mod.rs"]
mod slhdsa_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_digest::integrity;
use slhdsa_fips_common::{assert_every_service_refused, panic_message, sk};

#[test]
fn an_unwritten_slot_fails_before_any_slhdsa_service() {
    let sk = sk();
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first encoding runs the integrity test, which fails on the empty slot, and
    // `encode_out` leaves its buffer zeroized.
    let refused = format!("SLH-DSA cannot be used: {}", integrity::FAILURE_HELP);
    assert_eq!(panic_message(|| sk.encode()), refused);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    let mut out = [0xA5u8; 64];
    assert_eq!(panic_message(|| sk.encode_out(&mut out)), refused);
    assert_eq!(out, [0u8; 64]);

    // Nothing else is offered, and the SLH-DSA self-test never passed.
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_eq!(bouncycastle_pqc::slhdsa::self_test_status(), SelfTestStatus::Failed);
}
