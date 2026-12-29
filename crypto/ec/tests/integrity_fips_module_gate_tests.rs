//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first use of a service of this crate that has no
//! self-test of its own runs the software integrity test, which fails, so that service is never
//! made, and neither is any other. AS03.07 (NIST SP 800-140, March 2020, Section 6.3) inhibits
//! data output "while performing ... pre-operational self-tests", whatever the service. Empty
//! without the `cfg`; run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p
//! bouncycastle-ec --features fips --test integrity_fips_module_gate_tests`. Its own test
//! binary, as the error state is process-global.

#![cfg(bouncycastle_fips_integrity)]

mod module_gate_common;

use bouncycastle_core::errors::KeyAgreementError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
use bouncycastle_digest::integrity;
use bouncycastle_ec::hazmat::p256_comb::comb_multiply_base_point;
use bouncycastle_ec::hazmat::p256_scalar::P256Scalar;
use bouncycastle_ec::x25519::X25519PrivateKey;
use module_gate_common::{
    assert_decoding_refused, assert_no_service_is_made, ed448, ed25519, panic_message, rng,
};

#[test]
fn an_unwritten_slot_fails_before_any_service_without_a_self_test() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first X25519 key runs the integrity test, which fails on the empty slot: decoded,
    // since decoding computes the public key, and then generated.
    assert_decoding_refused(X25519PrivateKey::from_bytes(&[0x42; 32]).err());
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        X25519PrivateKey::generate(&mut rng()).err(),
        Some(KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    // Nothing else is offered, and a function that can only panic says what to do about it.
    let mut d = [0u8; 32];
    d[31] = 1;
    let message = panic_message(|| comb_multiply_base_point(&P256Scalar::from_be_bytes(&d)));
    assert!(message.starts_with("P-256 scalar multiplication cannot be used: "), "{message}");
    assert!(message.contains("--example install_integrity_hmac -- <program>"), "{message}");
    assert_no_service_is_made();
    // Nor Ed25519 or Ed448, whose own self-tests wait for the integrity test.
    ed25519::assert_nothing_is_made();
    ed448::assert_nothing_is_made();
}
