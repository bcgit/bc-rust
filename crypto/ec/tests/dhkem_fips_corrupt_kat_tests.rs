//! A KDF self-test that fails at the DHKEM's first use of it: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="sha256"'` the compiled-in SHA-256 digest is wrong, so
//! the ECC CDH self-test passes, the Diffie-Hellman step is done, and the refusal comes from the
//! HKDF-SHA256 step after it. Each DHKEM function returns it as `KEMError::SelfTestNotPassed`, with
//! its outputs zeroized. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="sha256"' cargo test -p bouncycastle-ec
//! --features fips --test dhkem_fips_corrupt_kat_tests`.

#![cfg(bouncycastle_fips_corrupt_kat = "sha256")]

#[path = "eccdh_fips_common/mod.rs"]
mod eccdh_fips_common;

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::dhkem::hazmat::{MAX_NH, labeled_expand, labeled_extract_out};
use bouncycastle_ec::dhkem::{DHKEM, derive_key_pair};
use bouncycastle_ec::eccdh::{ECCDH, self_test_status};
use bouncycastle_ec::x25519::X25519PrivateKey;
use eccdh_fips_common::{p256_peer, p256_sk, rng};
use std::process::Command;

type P256DHKEM = DHKEM<ECCDH<P256>, 65, 32, 32, 32>;

const REFUSED: KEMError = KEMError::SelfTestNotPassed(SelfTestStatus::Failed);

/// The environment variable that names the one case a child process runs.
const CASE: &str = "BC_DHKEM_CORRUPT_KAT_CASE";

fn stale_secret() -> KeyMaterial<32> {
    KeyMaterial::from_bytes(&[0xA5; 32]).unwrap()
}

fn encap() {
    let (mut enc, mut ss) = ([0xA5; 65], stale_secret());
    let refused = P256DHKEM::encap_rng_out(&p256_peer(), &mut rng(), &mut enc, &mut ss);
    assert_eq!(refused, Err(REFUSED));
    assert_eq!((enc, ss.key_len()), ([0; 65], 0));
}

fn auth_encap() {
    let (mut enc, mut ss) = ([0xA5; 65], stale_secret());
    let refused =
        P256DHKEM::auth_encap_rng_out(&p256_peer(), &p256_sk(), &mut rng(), &mut enc, &mut ss);
    assert_eq!(refused, Err(REFUSED));
    assert_eq!((enc, ss.key_len()), ([0; 65], 0));
}

/// DHKEM(X25519, HKDF-SHA256), through the key's role: not ECC CDH, and the same KDF.
fn x25519_encap() {
    let (pk, _) = X25519PrivateKey::generate(&mut rng()).unwrap();
    let (mut enc, mut ss) = ([0xA5; 32], stale_secret());
    assert_eq!(pk.encaps_out(&mut rng(), (), &mut enc, &mut ss), Err(REFUSED));
    assert_eq!((enc, ss.key_len()), ([0; 32], 0));
}

fn decap() {
    let mut ss = stale_secret();
    let enc: [u8; 65] = PublicKey::encode(&p256_peer());
    assert_eq!(P256DHKEM::decap_out(&enc, &p256_sk(), &mut ss), Err(REFUSED));
    assert_eq!(ss.key_len(), 0);
}

fn auth_decap() {
    let mut ss = stale_secret();
    let enc: [u8; 65] = PublicKey::encode(&p256_peer());
    assert_eq!(P256DHKEM::auth_decap_out(&enc, &p256_sk(), &p256_peer(), &mut ss), Err(REFUSED));
    assert_eq!(ss.key_len(), 0);
}

fn derive() {
    let ikm = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
    assert_eq!(derive_key_pair::<P256>(&ikm).err(), Some(REFUSED));
}

fn extract() {
    let mut out = [0xA5; MAX_NH];
    assert_eq!(labeled_extract_out::<SHA256>(b"KEM", &[], b"x", &[b"y"], &mut out), Err(REFUSED));
    assert_eq!(out, [0; MAX_NH]);
}

fn expand() {
    let prk = KeyMaterial::<MAX_NH>::from_bytes_as_type(&[0x5A; 32], KeyType::MACKey).unwrap();
    let mut out = [0xA5; 32];
    assert_eq!(labeled_expand::<SHA256>(b"KEM", &prk, b"x", &[], &mut out), Err(REFUSED));
    assert_eq!(out, [0; 32]);
}

const CASES: &[(&str, bool, fn())] = &[
    // The name, whether the case passes the ECC CDH gate first, and the case.
    ("encap", true, encap),
    ("auth_encap", true, auth_encap),
    ("decap", true, decap),
    ("auth_decap", true, auth_decap),
    ("derive_key_pair", true, derive),
    ("x25519_encap", false, x25519_encap),
    ("labeled_extract", false, extract),
    ("labeled_expand", false, expand),
];

/// Every case is the first use of the KDF in a process of its own, since the failure it meets is
/// permanent: this test runs its own binary again for each.
#[test]
fn a_kdf_self_test_failure_on_first_use_is_returned() {
    if let Ok(name) = std::env::var(CASE) {
        let (_, runs_ecc_cdh, case) = CASES.iter().find(|(n, ..)| *n == name).expect("a case");
        assert_eq!(error_state(), None);
        if *runs_ecc_cdh {
            // Its gate passes, so that the refusal below is the KDF's.
            bouncycastle_ec::eccdh::self_test().unwrap();
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        }
        case();
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::SHA256));
        return;
    }
    for (name, ..) in CASES {
        let child =
            Command::new(std::env::current_exe().unwrap()).env(CASE, name).output().unwrap();
        assert!(child.status.success(), "{name}: {}", String::from_utf8_lossy(&child.stdout));
    }
}
