//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="ed25519"'` the compiled-in Ed25519 signature is wrong, so
//! the first use of Ed25519 runs its self-test, which fails on the comparison itself. Nothing here
//! calls `enter_error_state` or a self-test: the gate does. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="ed25519"' cargo test -p bouncycastle-ec
//! --features fips --test ed25519_fips_corrupt_kat_tests`. Its own test binary, as the error state
//! is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "ed25519")]

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_ec::ed25519::{self_test, self_test_status};
use module_gate_common::{assert_no_service_is_made, ed25519};

#[test]
fn the_first_use_of_ed25519_fails_the_self_test_and_stops_the_module() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first service asked for runs the self-test, whose signature differs from the
    // (corrupted) known answer; every later one is refused without running it again.
    ed25519::assert_nothing_is_made();
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::Ed25519));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::Ed25519, SelfTestStatus::Failed))
    );

    // The module is in the error state: ECDSA, whose known answer is right, never runs its
    // self-test, and the services with no self-test are refused.
    assert_eq!(bouncycastle_ec::ecdsa::self_test_status(), SelfTestStatus::Failed);
    assert_no_service_is_made();
}
