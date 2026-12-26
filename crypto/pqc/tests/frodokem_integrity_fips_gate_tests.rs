//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first use of a FrodoKEM service, which has no
//! self-test of its own, runs the software integrity test, which fails, so that service is not
//! given, and neither is any other of `pqc::frodokem` or `pqc::frodokem_lowmemory`. AS03.07
//! (NIST SP 800-140, March 2020, Section 6.3) inhibits data output "while performing ...
//! pre-operational self-tests", whatever the service. Empty without the `cfg`; run it with
//! `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-pqc --features
//! fips --test frodokem_integrity_fips_gate_tests`. Its own test binary, as the error state is
//! process-global.

#![cfg(bouncycastle_fips_integrity)]

#[path = "frodokem_fips_common/mod.rs"]
mod frodokem_fips_common;

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::integrity;
use bouncycastle_pqc::frodokem::FrodoKEM976SHAKEPrivateKey;
use frodokem_fips_common::{
    REFUSED, assert_every_service_refused, assert_private_key_encoding_refused,
    assert_ungated_services_run, keys_made_without_a_gate, panic_message, rng,
};

#[test]
fn an_unwritten_slot_fails_before_any_frodokem_service() {
    let keys = keys_made_without_a_gate();
    assert_ungated_services_run(&keys);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first key generation runs the integrity test, which fails on the empty slot.
    assert_eq!(
        FrodoKEM976SHAKEPrivateKey::generate(&mut rng()).err(),
        Some(KEMError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    // Nothing else is offered, and a function that can only panic says what to do about it.
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    frodokem_fips_common::assert_expanding_refused(&keys, SelfTestStatus::Failed);
    assert_private_key_encoding_refused(&keys);
    let refused = format!("{REFUSED}{}", integrity::FAILURE_HELP);
    assert_eq!(panic_message(|| keys.low_sk.seed::<88>()), refused);
}
