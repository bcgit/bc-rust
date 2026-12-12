//! Every gated key constructor runs its algorithm's self-test when it is the first use in the
//! process: AES at each key length and three-key Triple-DES, through the strict form and
//! through the weak-key one. The statuses are process-global, so each case runs in a process of
//! its own: the one test here starts this binary again once per case, and the child, told its
//! case by `GATE_CASE`, makes that one key.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_fips::{SELF_TESTED, SelfTestStatus, SelfTestedAlgorithm, self_test_status};
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key};
use bouncycastle_symmetric::modes::{CBC, GCM};
use bouncycastle_symmetric::padding::PKCS7;
use bouncycastle_symmetric::tdes::TDES3Key;
use std::process::Command;

const CASE: &str = "GATE_CASE";

const CASES: [&str; 8] = [
    "aes128-strict", "aes128-weak", "aes192-strict", "aes192-weak", "aes256-strict", "aes256-weak",
    "tdes-strict", "tdes-weak",
];

/// The first key of the process: `K` from distinct, non-weak bytes, through the weak form with
/// the material claiming no strength when `weak`, and through the strict form otherwise. No
/// self-test has run before it, and `algorithm`'s, alone, has passed after it.
fn first_key<const N: usize, K: FromKeyMaterial<N>>(algorithm: SelfTestedAlgorithm, weak: bool) {
    let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let mut material = KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey)
        .expect("a symmetric cipher key");
    for tested in SELF_TESTED {
        assert_eq!(self_test_status(*tested), SelfTestStatus::NotRun, "{tested:?}");
    }

    let key: Result<K, SymmetricCipherError> = if weak {
        material.set_security_strength(SecurityStrength::None).expect("lowering a strength");
        K::from_key_material_allow_weak(&material)
    } else {
        K::from_key_material(&material)
    };
    let key = key.expect("a key");
    assert_eq!(key.security_strength() == SecurityStrength::None, weak);

    for tested in SELF_TESTED {
        let expected =
            if *tested == algorithm { SelfTestStatus::Passed } else { SelfTestStatus::NotRun };
        assert_eq!(self_test_status(*tested), expected, "{tested:?}");
    }
}

/// The child's half: the case `GATE_CASE` names, and nothing when it is not set.
#[test]
fn the_case_named_by_the_environment() {
    let Ok(case) = std::env::var(CASE) else { return };
    let (aes, tdes) = (SelfTestedAlgorithm::AES, SelfTestedAlgorithm::TDES);
    match case.as_str() {
        "aes128-strict" => first_key::<16, AES128Key<GCM>>(aes, false),
        "aes128-weak" => first_key::<16, AES128Key<GCM>>(aes, true),
        "aes192-strict" => first_key::<24, AES192Key<GCM>>(aes, false),
        "aes192-weak" => first_key::<24, AES192Key<GCM>>(aes, true),
        "aes256-strict" => first_key::<32, AES256Key<GCM>>(aes, false),
        "aes256-weak" => first_key::<32, AES256Key<GCM>>(aes, true),
        "tdes-strict" => first_key::<24, TDES3Key<CBC<PKCS7>>>(tdes, false),
        "tdes-weak" => first_key::<24, TDES3Key<CBC<PKCS7>>>(tdes, true),
        other => panic!("no case named {other}"),
    }
}

#[test]
fn each_constructor_runs_its_self_test_on_first_use() {
    if std::env::var(CASE).is_ok() {
        return;
    }
    let this_binary = std::env::current_exe().expect("the test binary's path");
    for case in CASES {
        let child = Command::new(&this_binary)
            .args(["--exact", "the_case_named_by_the_environment", "--test-threads", "1"])
            .env(CASE, case)
            .output()
            .expect("the test binary runs");
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{case}: {stdout}{}",
            String::from_utf8_lossy(&child.stderr)
        );
    }
}
