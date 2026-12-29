//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="pbkdf2"'` the compiled-in Master Key is wrong, so the
//! first use of PBKDF2 runs its self-test, which fails on the comparison itself. Nothing here
//! calls `enter_error_state` or a self-test: the gate does. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="pbkdf2"' cargo test -p bouncycastle-digest
//! --features fips --test pbkdf2_fips_corrupt_kat_tests`. Its own test binary, as the error state
//! is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "pbkdf2")]

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::hkdf;
use bouncycastle_digest::pbkdf2::{self_test, self_test_status};
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_digest::sm3::SM3;
use fips_helpers::{
    assert_every_gated_hkdf_refused, assert_every_gated_pbkdf2_refused, pbkdf2, pbkdf2_plain,
};

#[test]
fn the_first_use_of_pbkdf2_fails_the_self_test_and_stops_the_module() {
    // PBKDF2 over SM3 does not run the self-test, and derives.
    assert_eq!(pbkdf2::<SM3>().0, Ok(32));
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first gated derivation, over another hash than the known answer's and through the
    // plain-buffer entry point, runs it.
    let refused = || Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(pbkdf2_plain::<SHA3_256>(), (refused(), [0; 32]));
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::PBKDF2));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);

    // Every later one is refused without running it again.
    assert_every_gated_pbkdf2_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::PBKDF2, SelfTestStatus::Failed))
    );

    // The module is in the error state: HKDF, whose known answer is right, is refused, and so is
    // PBKDF2 over SM3.
    assert_eq!(hkdf::self_test_status(), SelfTestStatus::Failed);
    assert_every_gated_hkdf_refused(SelfTestStatus::Failed);
    assert_eq!(pbkdf2::<SM3>().0, refused());
}
