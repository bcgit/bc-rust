//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="kbkdf"'` the compiled-in keying material is wrong, so the
//! first use of a KDF the KBKDF self-test gates runs it, and it fails on the comparison itself.
//! Nothing here calls `enter_error_state` or a self-test before the gate does. Empty without that
//! `cfg`; run it with `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="kbkdf"' cargo test -p
//! bouncycastle-symmetric --features fips --test kbkdf_fips_corrupt_kat_tests`. Its own test
//! binary, as the error state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "kbkdf")]

#[path = "kbkdf_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::key_material::{KeyMaterialTrait, KeyType};
use bouncycastle_symmetric::aes;
use bouncycastle_symmetric::kbkdf::{PRF_CMAC_AES128, self_test, self_test_status};
use fips_helpers::{
    assert_every_gated_kdf_refused, assert_every_other_kdf_derives, assert_every_other_kdf_refused,
    kmac, modes,
};

#[test]
fn the_first_derivation_fails_the_self_test_and_stops_the_module() {
    // The KDFs it does not gate do not run the self-test, and derive.
    assert_every_other_kdf_derives();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(aes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first gated derivation runs it: the KDF Using KMAC, which shares neither mode nor PRF
    // with the known answer.
    let [(first, out), _] = kmac(32);
    assert_eq!(first, Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed)));
    assert_eq!(out.key_type(), KeyType::Zeroized);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::KBKDF));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);

    // Every later one is refused without running it again.
    for (result, _) in modes::<PRF_CMAC_AES128>(16, 32) {
        assert_eq!(result, Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed)));
    }
    assert_every_gated_kdf_refused(SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::KBKDF, SelfTestStatus::Failed))
    );

    // The module is in the error state: AES, whose known answers are right, has not passed, and the
    // KDFs that derived before are refused.
    assert_eq!(aes::self_test_status(), SelfTestStatus::Failed);
    assert_every_other_kdf_refused(SelfTestStatus::Failed);
}
