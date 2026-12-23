//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first use of a service of this crate that has no
//! self-test of its own runs the software integrity test, which fails, so that service is never
//! made, and neither is any other. AS03.07 (NIST SP 800-140, March 2020, Section 6.3) inhibits
//! data output "while performing ... pre-operational self-tests", whatever the service. Empty
//! without the `cfg`; run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p
//! bouncycastle-symmetric --features fips --test integrity_fips_module_gate_tests`. Its own test
//! binary, as the error state is process-global.

#![cfg(bouncycastle_fips_integrity)]

mod module_gate_common;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_digest::integrity;
use bouncycastle_symmetric::modes::CTR;
use bouncycastle_symmetric::poly1305::hazmat::key_from_bytes;
use bouncycastle_symmetric::sm4::SM4Key;
use module_gate_common::{assert_no_service_is_made, panic_message};

#[test]
fn an_unwritten_slot_fails_before_any_service_without_a_self_test() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first SM4 key runs the integrity test, which fails on the empty slot.
    let material =
        KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey).unwrap();
    assert_eq!(
        SM4Key::<CTR>::from_key_material(&material).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    // Nothing else is offered, and the constructor that can only panic says what to do about it.
    let message = panic_message(|| key_from_bytes(&[1; 32]));
    assert!(message.starts_with("Poly1305 cannot be used: "), "{message}");
    assert!(message.contains("--example install_integrity_hmac -- <program>"), "{message}");
    assert_no_service_is_made();
}
