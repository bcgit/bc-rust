//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="rsa"'` the compiled-in RSA signature is wrong, so the
//! first RSA signature runs the self-test, which fails on the comparison itself. Nothing here
//! calls `enter_error_state` or a self-test: the gate does. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="rsa"' cargo test -p bouncycastle-modexp
//! --features fips --test rsa_signature_fips_corrupt_kat_tests`. Its own test binary, as the error
//! state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "rsa")]

mod rsa_module_gate_common;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::sha2::sha256_self_test_status;
use bouncycastle_modexp::rsa::{self_test, self_test_status};
use rsa_module_gate_common::{assert_no_service_is_made, assert_no_signature_service_is_made};

#[test]
fn the_first_rsa_signature_fails_the_self_test_and_stops_the_module() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first service asked for runs the self-test, whose signature differs from the
    // (corrupted) known answer; every later one is refused without running it again.
    assert_no_signature_service_is_made();
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::RSA));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::RSA, SelfTestStatus::Failed))
    );

    // The module is in the error state: SHA-256, whose known answer is right, has stopped, and
    // the RSA services with no self-test are refused.
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Failed);
    assert_no_service_is_made();
}
