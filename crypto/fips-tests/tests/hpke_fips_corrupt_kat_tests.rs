//! A KDF self-test that fails at an HPKE key schedule's first use of it: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="sha256"'` the compiled-in SHA-256 digest is wrong, so
//! under DHKEM(X448, HKDF-SHA512) with HKDF-SHA256 as the HPKE KDF the KEM step is done and the
//! refusal comes from the key schedule after it. Each setup returns it as
//! `HPKEError::KEMError(KEMError::SelfTestNotPassed(..))`, with its outputs zeroized. Empty
//! without that `cfg`; run it with `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="sha256"'
//! cargo test -p bouncycastle-fips-tests --test hpke_fips_corrupt_kat_tests`.

#![cfg(bouncycastle_fips_corrupt_kat = "sha256")]

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::x448::{X448PrivateKey, X448PublicKey};
use bouncycastle_hybrid::hpke::{
    HPKEAuthRecipient, HPKEAuthSender, HPKEError, HPKEParams, HPKERecipient, HPKESender,
};
use bouncycastle_symmetric::aes::AES128Key;
use bouncycastle_symmetric::modes::GCM;
use std::process::Command;

const REFUSED: HPKEError = HPKEError::KEMError(KEMError::SelfTestNotPassed(SelfTestStatus::Failed));

/// The environment variable that names the one case a child process runs.
const CASE: &str = "BC_HPKE_CORRUPT_KAT_CASE";

/// A deterministic RNG at 256 bits, which works whatever the module's state.
fn rng() -> FixedSeedRNG<[u8; 64]> {
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    rng
}

fn params() -> HPKEParams<'static, SHA256, AES128Key<GCM>> {
    HPKEParams::new(b"info")
}

/// The recipient's key pair and an `enc` it decapsulates, made with the KEM alone, whose
/// HKDF-SHA512 passes its self-tests.
fn keys() -> (X448PublicKey, X448PrivateKey, [u8; 56]) {
    let (pk, sk) = X448PrivateKey::generate(&mut rng()).unwrap();
    let (mut enc, mut sent, mut received) = ([0; 56], KeyMaterial::<64>::new(), KeyMaterial::new());
    pk.encaps_out(&mut rng(), (), &mut enc, &mut sent).unwrap();
    sk.decaps_out(&enc, (), &mut received).unwrap();
    assert_eq!(sent.ref_to_bytes(), received.ref_to_bytes());
    (pk, sk, enc)
}

fn setup_sender() {
    let (pk, ..) = keys();
    assert_eq!(pk.setup_sender(&mut rng(), params()).err(), Some(REFUSED));
}

fn setup_recipient() {
    let (_, sk, enc) = keys();
    assert_eq!(sk.setup_recipient(&enc, params()).err(), Some(REFUSED));
}

fn setup_auth_sender() {
    let (pk, sk, _) = keys();
    assert_eq!(pk.setup_auth_sender(&mut rng(), &sk, params()).err(), Some(REFUSED));
}

fn setup_auth_recipient() {
    let (pk, sk, _) = keys();
    // Any public key serves as `enc`, and the pair as the sender's own.
    let enc: [u8; 56] = PublicKey::encode(&pk);
    assert_eq!(sk.setup_auth_recipient(&enc, &pk, params()).err(), Some(REFUSED));
}

fn seal() {
    let (pk, ..) = keys();
    let mut ct = [0xA5; 32];
    assert_eq!(pk.seal_out(&mut rng(), params(), b"aad", &[0; 16], &mut ct), Err(REFUSED));
    assert_eq!(ct, [0; 32]);
}

fn open() {
    let (_, sk, enc) = keys();
    let mut pt = [0xA5; 16];
    assert_eq!(sk.open_out(&enc, params(), b"aad", &[0; 32], &mut pt), Err(REFUSED));
    assert_eq!(pt, [0; 16]);
}

fn send_export() {
    let (pk, ..) = keys();
    let mut out = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    assert_eq!(pk.send_export_out(&mut rng(), params(), b"", &mut out), Err(REFUSED));
    assert_eq!(out.key_len(), 0);
}

fn receive_export() {
    let (_, sk, enc) = keys();
    let mut out = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    assert_eq!(sk.receive_export_out(&enc, params(), b"", &mut out), Err(REFUSED));
    assert_eq!(out.key_len(), 0);
}

const CASES: &[(&str, fn())] = &[
    ("setup_sender", setup_sender),
    ("setup_recipient", setup_recipient),
    ("setup_auth_sender", setup_auth_sender),
    ("setup_auth_recipient", setup_auth_recipient),
    ("seal", seal),
    ("open", open),
    ("send_export", send_export),
    ("receive_export", receive_export),
];

/// Every case is the first use of HKDF-SHA256 in a process of its own, since the failure it
/// meets is permanent: this test runs its own binary again for each.
#[test]
fn a_kdf_self_test_failure_in_the_key_schedule_is_returned() {
    if let Ok(name) = std::env::var(CASE) {
        let (_, case) = CASES.iter().find(|(n, _)| *n == name).expect("a case");
        assert_eq!(error_state(), None);
        case();
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::SHA256));
        return;
    }
    for (name, _) in CASES {
        let child =
            Command::new(std::env::current_exe().unwrap()).env(CASE, name).output().unwrap();
        assert!(child.status.success(), "{name}: {}", String::from_utf8_lossy(&child.stdout));
    }
}
