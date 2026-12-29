//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: writing a private key out as the first use of the
//! module runs the software integrity test, which fails, so nothing is written, by that key or
//! by any other. The key is one never filled, the only private key there is before a gate has
//! been passed. Empty without the `cfg`; run it with
//! `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-modexp --features
//! fips --test rsa_integrity_fips_encode_gate_tests`. Its own test binary, as the integrity test
//! runs once in a process.

#![cfg(bouncycastle_fips_integrity)]

mod rsa_module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_digest::integrity;
use bouncycastle_modexp::rsa::RSAPrivateKey;
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PSS_SHA256, RSA2048KEMPrivateKey, SK_LEN};
use rsa_module_gate_common::{assert_encoding_refused, panic_message, stopped};

#[test]
fn encoding_a_private_key_first_runs_the_integrity_test() {
    let sk = RSAPrivateKey::<RSA2048_PSS_SHA256>::zeroized();
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first encoding runs the test, which fails on the empty slot.
    let mut out = [0xA5u8; SK_LEN];
    let message = panic_message(|| PrivateKey::encode_out(&sk, &mut out));
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(message, stopped("RSA"));
    assert_eq!(out, [0u8; SK_LEN]);

    // No form of any key writes anything after it.
    assert_encoding_refused(&sk);
    assert_encoding_refused(&RSA2048KEMPrivateKey::zeroized());
}
