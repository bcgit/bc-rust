//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="ecdsa"'` the compiled-in ECDSA signature is wrong, so the first
//! use of ECDSA runs its self-test, which fails on the comparison itself. Nothing here calls
//! `enter_error_state` or a self-test: the gate does. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="ecdsa"' cargo test -p bouncycastle-ec --features
//! fips --test ecdsa_fips_corrupt_kat_tests`. Its own test binary, as the error state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "ecdsa")]

#[path = "ecdsa_fips_common/mod.rs"]
mod ecdsa_fips_common;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_ec::ecdsa::{self_test, self_test_status};
use ecdsa_fips_common::{
    assert_every_service_refused, assert_outside_the_module_refused,
    assert_private_key_encoding_refused,
};

#[test]
fn the_first_use_of_ecdsa_fails_the_self_test_and_stops_the_module() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first service asked for runs the self-test, whose fixed-`k` signature differs from
    // the (corrupted) known answer; every later one is refused without running it again.
    assert_every_service_refused(SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::ECDSA));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ECDSA, SelfTestStatus::Failed))
    );

    // The module is in the error state: a key no longer encodes, ECC CDH, whose known answer is
    // right, never runs its self-test, and the services with no self-test are refused.
    assert_private_key_encoding_refused();
    assert_eq!(bouncycastle_ec::eccdh::self_test_status(), SelfTestStatus::Failed);
    assert_outside_the_module_refused();
}
