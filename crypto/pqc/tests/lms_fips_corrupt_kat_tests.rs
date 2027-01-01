//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="lms"'` one bit of the compiled-in root of each HSS
//! public key is wrong, so the first use of LMS runs its self-test, which fails on the
//! comparison itself. Nothing here calls `enter_error_state` or a self-test: the gate does.
//! Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="lms"' cargo test -p bouncycastle-pqc
//! --features fips --test lms_fips_corrupt_kat_tests`. Its own test binary, as the error state is
//! process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "lms")]

mod lms_fips_common;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::sha2::sha256_self_test_status;
use bouncycastle_pqc::lms::{self_test, self_test_status};
use lms_fips_common::assert_every_service_refused;

#[test]
fn the_first_use_of_lms_fails_the_self_test_and_stops_the_module() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first service asked for runs the self-test, which computes a root other than the
    // (corrupted) known answer; every later one is refused without running it again.
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::LMS));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::LMS, SelfTestStatus::Failed))
    );

    // The module is in the error state: SHA-256, whose self-test passed before LMS's ran, reads
    // Failed with every other algorithm.
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Failed);
}
