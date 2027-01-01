//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: an LMS or HSS verification as the first use of the
//! module runs the software integrity test, which fails, so nothing is verified and the LMS
//! self-test never passes. Empty without the `cfg`; run it with `RUSTFLAGS="--cfg
//! bouncycastle_fips_integrity" cargo test -p bouncycastle-pqc --features fips --test
//! lms_integrity_fips_gate_tests`. Its own test binary, as the error state is process-global.

#![cfg(bouncycastle_fips_integrity)]

mod lms_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha2::sha256_self_test_status;
use lms_fips_common::{assert_every_service_refused, ungated, vectors};

#[test]
fn an_unwritten_slot_fails_before_any_lms_service() {
    // Decoding and printing a key are no service, and run nothing.
    for vector in vectors() {
        ungated(&vector);
    }
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first verification runs the integrity test, which fails on the empty slot, and the
    // refusals name it as the cause.
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(bouncycastle_pqc::lms::self_test_status(), SelfTestStatus::Failed);
}
