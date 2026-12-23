//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the SHA-2 and HMAC self-tests still pass, since the
//! integrity test is built on them, but the first SHA-2 hash fails the integrity test, enters the
//! error state, and no hash or HMAC key is ever made. Empty without the `cfg`; run it with
//! `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-digest --features fips
//! --test integrity_fips_unwritten_slot_tests` (of the crate's other test binaries only
//! `integrity_fips_module_gate_tests` and the `integrity_fips_*_gate_tests` pass in that build,
//! as it should be). Its own test binary, as the error state is process-global.

#![cfg(bouncycastle_fips_integrity)]

use bouncycastle_core::errors::MACError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha2::{SHA256, sha256_self_test, sha512_self_test_status};
use bouncycastle_digest::sha3::SHA3_256;

#[test]
fn an_unwritten_slot_fails_before_any_service() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    // A CAST the integrity test does not depend on passes on its own.
    sha256_self_test().unwrap();
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);

    // The first hash runs the integrity test, which fails on the empty slot.
    let Err(panic) = std::panic::catch_unwind(SHA256::default) else { panic!("a hash was made") };
    let message = panic.downcast_ref::<String>().unwrap();
    assert!(message.contains("--example install_integrity_hmac -- <program>"), "{message}");
    // It ran SHA-512's self-test first (and HMAC's), and recorded its own failure.
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);

    // Nothing else is offered: not an HMAC key, not a SHA-3 hash, not a re-run.
    let material = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::MACKey).unwrap();
    assert_eq!(
        HMACKey::<SHA256>::from_key_material_allow_weak(&material).err(),
        Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert!(std::panic::catch_unwind(SHA3_256::default).is_err());
    assert_eq!(
        integrity::self_test(),
        Err(SelfTestError::NotPassed(
            SelfTestedAlgorithm::SoftwareIntegrity,
            SelfTestStatus::Failed
        ))
    );
    assert_eq!(
        integrity::require_passed(),
        Err(SelfTestError::NotPassed(
            SelfTestedAlgorithm::SoftwareIntegrity,
            SelfTestStatus::Failed
        ))
    );
}

/// A program with the test has the marker a post-link tool looks for, once, beside its slot.
/// (Nothing here names the marker's bytes, which would put a second copy in this file.)
#[test]
fn the_program_has_the_test_marker_and_the_slot() {
    let file = std::fs::read("/proc/self/exe").unwrap();
    let marker = bouncycastle_fips_image::find_test_marker(&file).expect("one test marker");
    let slot = bouncycastle_fips_image::find_slot(&file).expect("one slot");
    // Both in a read-only segment, as constants are.
    let segments = bouncycastle_fips_image::read_only_segments(&file).unwrap();
    for at in [marker, slot] {
        assert!(segments.as_slice().iter().any(|s| s.offset <= at && at < s.offset + s.filesz));
    }
}
