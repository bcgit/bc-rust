//! What the `x25519mlkem768_fips_*` binaries share: every X25519MLKEM768 service that waits for
//! ML-KEM's self-test, each as the first use of ML-KEM in a process of its own, since a self-test
//! runs once and a failure is permanent.

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey, RNG};
use bouncycastle_hybrid::x25519mlkem768::{
    CT_LEN, PK_LEN, SS_LEN, X25519MLKEM768PrivateKey, X25519MLKEM768PublicKey,
};
use bouncycastle_pqc::mlkem;
use std::process::Command;

/// The environment variable that names the one case a child process runs.
const CASE: &str = "BC_X25519MLKEM768_FIPS_CASE";

/// The start of the RNG's output, by which a draw is seen.
const FIRST_DRAW: [u8; 4] = [1, 2, 3, 4];

type Rng = FixedSeedRNG<[u8; 251]>;

/// An RNG of 256 bits of strength, which works whatever the module's state.
fn rng() -> Rng {
    FixedSeedRNG::new(core::array::from_fn(|i| i as u8 + 1))
}

/// A public key decoded, which waits for SHA-3's self-test and not for ML-KEM's: the ML-KEM half
/// is 𝐭̂ = 0 and ρ = 0, and the X25519 half the base point.
fn public_key() -> X25519MLKEM768PublicKey {
    let mut bytes = [0u8; PK_LEN];
    bytes[PK_LEN - 32] = 9;
    X25519MLKEM768PublicKey::from_bytes(&bytes).unwrap()
}

/// A private key never filled, which is the only one there is before a key generation.
fn private_key() -> X25519MLKEM768PrivateKey {
    X25519MLKEM768PrivateKey::zeroized()
}

fn filled() -> KeyMaterial<SS_LEN> {
    KeyMaterial::from_bytes(&[0xA5; SS_LEN]).unwrap()
}

fn encaps_out(rng: &mut Rng) -> Result<(), KEMError> {
    let (mut ct, mut ss) = ([0xA5; CT_LEN], filled());
    let done = public_key().encaps_out(rng, RawSharedSecret, &mut ct, &mut ss);
    if done.is_err() {
        assert_eq!((ct, ss.key_len()), ([0; CT_LEN], 0));
    }
    done.map(drop)
}

fn decaps_out(_: &mut Rng) -> Result<(), KEMError> {
    let mut ss = filled();
    let done = private_key().decaps_out(&[0; CT_LEN], RawSharedSecret, &mut ss);
    if done.is_err() {
        assert_eq!(ss.key_len(), 0);
    }
    done.map(drop)
}

type Case = fn(&mut Rng) -> Result<(), KEMError>;

const CASES: &[(&str, Case)] = &[
    ("generate", |rng| X25519MLKEM768PrivateKey::generate(rng).map(drop)),
    ("generate_out", |rng| X25519MLKEM768PrivateKey::generate_out(rng, &mut private_key())),
    ("pub_key", |_| private_key().pub_key().map(drop)),
    ("create_encapsulator", |_| public_key().create_encapsulator(RawSharedSecret).map(drop)),
    ("encaps", |rng| public_key().encaps(rng, RawSharedSecret).map(drop)),
    ("encaps_out", encaps_out),
    ("create_decapsulator", |_| private_key().create_decapsulator(RawSharedSecret).map(drop)),
    ("decaps", |_| private_key().decaps(&[0; CT_LEN], RawSharedSecret).map(drop)),
    ("decaps_out", decaps_out),
];

/// Runs the test binary again for each case, in which the service is asked for with no self-test
/// of ML-KEM run, and `check` is given its result and whether it drew from its RNG.
pub fn each_service_is_the_first_use_of_mlkem(check: fn(Result<(), KEMError>, bool)) {
    if let Ok(name) = std::env::var(CASE) {
        let (_, case) = CASES.iter().find(|(n, _)| *n == name).expect("a case");
        assert_eq!(mlkem::self_test_status(), SelfTestStatus::NotRun);
        assert_eq!(error_state(), None);
        let mut rng = rng();
        let result = case(&mut rng);
        let mut next = [0u8; FIRST_DRAW.len()];
        rng.next_bytes_out(&mut next).unwrap();
        check(result, next != FIRST_DRAW);
        return;
    }
    for (name, _) in CASES {
        let child =
            Command::new(std::env::current_exe().unwrap()).env(CASE, name).output().unwrap();
        assert!(child.status.success(), "{name}: {}", String::from_utf8_lossy(&child.stdout));
    }
}
