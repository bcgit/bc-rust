//! A real known-answer mismatch, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="sha256"'` the compiled-in SHA-256 digest is wrong, so
//! the first use of SHA-256 runs its self-test, which fails on the comparison itself. Nothing
//! here calls `enter_error_state` or a self-test: the gate does. Empty without that `cfg`; run it
//! with `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="sha256"' cargo test -p
//! bouncycastle-digest --features fips --test sha2_fips_corrupt_kat_tests`. Its own test binary,
//! as the error state is process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "sha256")]

#[path = "sha2_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::MACError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha2::{
    SHA256, SHA512, sha256_self_test, sha256_self_test_status, sha512_self_test,
    sha512_self_test_status,
};
use bouncycastle_digest::sm3::SM3;
use fips_helpers::{
    assert_every_sha256_family_hash_refused, assert_every_sha512_family_hash_refused, panics,
};

#[test]
fn the_first_sha256_hash_fails_the_self_test_and_stops_the_module() {
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first hash asked for runs the self-test, which computes a digest other than the
    // (corrupted) known answer.
    assert!(panics(SHA256::new));
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SHA256));
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Failed);

    // No SHA-256 family hash is made, by any constructor, and the self-test does not run again.
    assert_every_sha256_family_hash_refused([0; 108], SelfTestStatus::Failed);
    assert_eq!(
        sha256_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA256, SelfTestStatus::Failed))
    );

    // The module is in the error state: SHA-512, whose known answer is right, never runs its
    // self-test and is refused, and so are an HMAC key and a service with no self-test.
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Failed);
    assert_every_sha512_family_hash_refused([0; 204], SelfTestStatus::Failed);
    assert_eq!(
        sha512_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA512, SelfTestStatus::Failed))
    );
    let material = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
    assert_eq!(
        HMACKey::<SHA512>::from_key_material(&material).err(),
        Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert!(panics(SM3::new));
}
