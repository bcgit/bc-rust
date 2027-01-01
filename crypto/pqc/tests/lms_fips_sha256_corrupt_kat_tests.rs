//! A hash self-test that fails at the first use of LMS: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="sha256"'` the compiled-in SHA-256 digest is wrong. LMS's
//! self-test runs SHA-256's before its own known answers, so the failure is returned as
//! `SignatureError::SelfTestNotPassed`, where a hash made inside them would panic. Empty without
//! that `cfg`; run it with `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="sha256"' cargo test
//! -p bouncycastle-pqc --features fips --test lms_fips_sha256_corrupt_kat_tests`. Its own test
//! binary, as the error state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "sha256")]

mod lms_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_pqc::lms::self_test_status;
use lms_fips_common::assert_every_service_refused;

#[test]
fn a_sha256_self_test_failure_on_first_use_is_returned() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first of them runs the self-tests, and none panics.
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SHA256));
}
