//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first use of an RSA service runs the software
//! integrity test, which fails, so that service is never made, and neither is any other. AS03.07
//! (NIST SP 800-140, March 2020, Section 6.3) inhibits data output "while performing ...
//! pre-operational self-tests", whatever the service. Empty without the `cfg`; run it with
//! `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-modexp --features
//! fips --test rsa_integrity_fips_module_gate_tests`. Its own test binary, as the error state is
//! process-global.

#![cfg(bouncycastle_fips_integrity)]

mod rsa_module_gate_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::integrity;
use bouncycastle_modexp::rsa::RSAPrivateKey;
use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
use rsa_module_gate_common::{assert_no_service_is_made, weak_rng};

#[test]
fn an_unwritten_slot_fails_before_any_service() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first key generation runs the integrity test, which fails on the empty slot, before
    // it looks at its RNG.
    assert_eq!(
        RSAPrivateKey::<RSA2048_PSS_SHA256>::generate(&mut weak_rng()).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    assert_no_service_is_made();
}
