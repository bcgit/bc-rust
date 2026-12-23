//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: writing a private key out as the first use of the
//! module runs the software integrity test, which fails, so nothing is written, by that key or
//! by any other. A private key is decoded for it, which no gate covers on these curves. Empty
//! without the `cfg`; run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p
//! bouncycastle-ec --features fips --test integrity_fips_encode_gate_tests`. Its own test
//! binary, as the integrity test runs once in a process.

#![cfg(bouncycastle_fips_integrity)]

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::sm2::encryption::SM2EncryptionPrivateKey;
use bouncycastle_ec::{P256, Secp256K1};
use module_gate_common::panic_message;

/// A scalar in range on every curve here.
const D: [u8; 32] = [0x11; 32];

fn assert_refused(message: String, service: &str) {
    assert_eq!(message, format!("{service} cannot be used: {}", integrity::FAILURE_HELP));
}

#[test]
fn encoding_a_private_key_first_runs_the_integrity_test() {
    let ecdsa = ECDSAPrivateKey::<P256, SHA256>::from_bytes(&D).unwrap();
    let eccdh = ECCDHPrivateKey::<P256>::from_bytes(&D).unwrap();
    let eccdh_k1 = ECCDHPrivateKey::<Secp256K1>::from_bytes(&D).unwrap();
    let sm2 = SM2EncryptionPrivateKey::from_bytes(&D).unwrap();
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first encoding runs the test, which fails on the empty slot.
    assert_refused(panic_message(|| PrivateKey::encode(&ecdsa)), "ECDSA");
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    // No form of any key writes anything after it, and `encode_out` leaves its buffer zeroized.
    let mut out = [0xA5u8; 32];
    assert_refused(panic_message(|| PrivateKey::encode_out(&ecdsa, &mut out)), "ECDSA");
    assert_eq!(out, [0u8; 32]);
    assert_refused(panic_message(|| PrivateKey::encode(&eccdh)), "ECC CDH");
    let mut out = [0xA5u8; 32];
    assert_refused(panic_message(|| PrivateKey::encode_out(&eccdh, &mut out)), "ECC CDH");
    assert_eq!(out, [0u8; 32]);
    assert_refused(panic_message(|| PrivateKey::encode(&eccdh_k1)), "ECC-CDH-secp256k1");
    let mut out = [0xA5u8; 32];
    assert_refused(
        panic_message(|| PrivateKey::encode_out(&eccdh_k1, &mut out)),
        "ECC-CDH-secp256k1",
    );
    assert_eq!(out, [0u8; 32]);
    assert_refused(panic_message(|| PrivateKey::encode(&sm2)), "SM2 encryption");
    let mut out = [0xA5u8; 32];
    assert_refused(panic_message(|| PrivateKey::encode_out(&sm2, &mut out)), "SM2 encryption");
    assert_eq!(out, [0u8; 32]);
}
