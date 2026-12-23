//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="aes"'` the compiled-in AES-GCM tag is wrong, so the first
//! use of AES runs its self-test, which fails on the comparison itself. Nothing here calls
//! `enter_error_state` or a self-test: the gate does. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="aes"' cargo test -p bouncycastle-symmetric --features
//! fips --test aes_fips_corrupt_kat_tests`. Its own test binary, as the error state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "aes")]

#[path = "aes_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::key_material::KeyType;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_symmetric::aes::{self_test, self_test_status};
use bouncycastle_symmetric::modes::{Blocks, CBC};
use bouncycastle_symmetric::tdes::TDES3Key;
use fips_helpers::{assert_every_key_refused, gcm_key, material};

#[test]
fn the_first_aes_key_fails_the_self_test_and_stops_the_module() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first key asked for runs the self-test, whose GCM encryption gives a tag other than
    // the (corrupted) known answer.
    assert_eq!(
        gcm_key().err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);

    // No AES key of any kind is made, and the self-test does not run again.
    assert_every_key_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::AES, SelfTestStatus::Failed))
    );

    // The module is in the error state: Triple-DES, whose known answers are right, is refused
    // without running its self-test.
    assert_eq!(bouncycastle_symmetric::tdes::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        TDES3Key::<CBC<Blocks>>::from_key_material(&material::<24>(KeyType::SymmetricCipherKey))
            .err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
}
