//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is, with the one-step KDF the first thing asked for: its
//! self-test asks the software integrity test before it runs, that test fails, and nothing is
//! derived, over SHA-3 or SHA-2. Empty without the `cfg`; run it with
//! `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-digest
//! --features fips --test integrity_fips_concatkdf_gate_tests`. Its own test binary, as the
//! error state is process-global.

#![cfg(bouncycastle_fips_integrity)]

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::concatkdf::{self, ConcatKDF, ConcatKDFParams};
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::{self, SHA3_256};

/// 32 bytes through the one-step KDF over `H`, into a buffer that held stale bytes.
fn derive<H: ConcatKDFParams>() -> (Result<usize, KDFError>, KeyMaterial<64>) {
    let z = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SharedSecret).unwrap();
    let mut out =
        KeyMaterial::<64>::from_bytes_as_type(&[0xA5; 64], KeyType::CryptographicRandom).unwrap();
    (ConcatKDF::<H>::new().derive_key_out(&z, b"info", 32, &mut out), out)
}

#[test]
fn the_concatkdf_self_test_waits_on_the_integrity_test() {
    assert_eq!(concatkdf::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The self-test asks the integrity test before its own known answer, which is over a hash
    // with no gate; that fails on the empty slot.
    assert!(concatkdf::self_test().is_err());
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(concatkdf::self_test_status(), SelfTestStatus::Failed);
    // The SHA-3 self-test never ran.
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Failed);

    // Nothing is derived, and the output is zeroized.
    let refused = Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    for (result, out) in [derive::<SHA3_256>(), derive::<SHA256>()] {
        assert_eq!(result, refused);
        assert_eq!(out.key_type(), KeyType::Zeroized);
    }
}
