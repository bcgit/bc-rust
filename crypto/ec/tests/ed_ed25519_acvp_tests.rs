//! NIST ACVP EdDSA vectors for Ed25519 and Ed25519ph (the ACVP-Server sample vector sets
//! `EDDSA-KeyGen-1.0`, `EDDSA-SigGen-1.0` and `EDDSA-SigVer-1.0`, in `bc-test-data/crypto/acvp`):
//! the public key of each private key, each signature, made and verified, and whether each
//! signature to verify is accepted. The ED-448 groups are not read. A signature generation group's
//! private key is only in its `internalProjection.json`. The Ed25519 self-test of the `fips`
//! feature takes its known answers from these sets.

use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json};
use bouncycastle_ec::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};

fn hex(v: &Value) -> Vec<u8> {
    bouncycastle_core::hex::decode(v.as_str().unwrap()).unwrap()
}

/// The groups of `filename` of the vector set `set` whose curve is Ed25519.
fn ed25519_groups(set: &str, filename: &str) -> Vec<Value> {
    let file = bc_test_data_json(&format!("crypto/acvp/{set}"), filename);
    let groups = file["testGroups"].as_array().unwrap();
    groups.iter().filter(|g| g["curve"] == "ED-25519").cloned().collect()
}

#[test]
fn key_generation() {
    // The private keys and the public keys are both answers of a key generation, so both are in
    // the expected results, whose groups do not name the curve: the prompt's do.
    let groups = ed25519_groups("EDDSA-KeyGen-1.0", "prompt.json");
    assert_eq!(groups.len(), 1);
    let expected = bc_test_data_json("crypto/acvp/EDDSA-KeyGen-1.0", "expectedResults.json");
    let expected = expected["testGroups"].as_array().unwrap();
    let answers = expected.iter().find(|g| g["tgId"] == groups[0]["tgId"]).unwrap();
    let tests = answers["tests"].as_array().unwrap();
    for test in tests {
        let sk = Ed25519PrivateKey::from_bytes(&hex(&test["d"])).unwrap();
        assert_eq!(sk.pub_key().unwrap().encode().as_slice(), hex(&test["q"]), "{}", test["tcId"]);
    }
    assert_eq!(tests.len(), 3);
}

#[test]
fn signature_generation() {
    let (mut pure, mut prehash) = (0, 0);
    for group in ed25519_groups("EDDSA-SigGen-1.0", "internalProjection.json") {
        let sk = Ed25519PrivateKey::from_bytes(&hex(&group["d"])).unwrap();
        let pk = sk.pub_key().unwrap();
        assert_eq!(pk.encode().as_slice(), hex(&group["q"]));
        for test in group["tests"].as_array().unwrap() {
            let id = &test["tcId"];
            let (msg, ctx) = (hex(&test["message"]), hex(&test["context"]));
            let sig = if group["preHash"].as_bool().unwrap() {
                prehash += 1;
                let sig = sk.as_prehash().sign_deterministic(&msg, &ctx).unwrap();
                assert_eq!(pk.as_prehash().verify(&msg, &ctx, &sig), Ok(()), "{id}");
                sig
            } else {
                pure += 1;
                assert!(ctx.is_empty(), "{id}: Ed25519 has no context");
                let sig = sk.sign_deterministic(&msg, ()).unwrap();
                assert_eq!(pk.verify(&msg, (), &sig), Ok(()), "{id}");
                sig
            };
            assert_eq!(sig.as_slice(), hex(&test["signature"]), "{id}");
        }
    }
    assert_eq!((pure, prehash), (42, 42));
}

#[test]
fn signature_verification() {
    let expected = bc_test_data_json("crypto/acvp/EDDSA-SigVer-1.0", "expectedResults.json");
    let expected = expected["testGroups"].as_array().unwrap();
    let (mut accepted, mut rejected) = (0, 0);
    for group in ed25519_groups("EDDSA-SigVer-1.0", "prompt.json") {
        let answers = expected.iter().find(|g| g["tgId"] == group["tgId"]).unwrap();
        let answers = answers["tests"].as_array().unwrap();
        for test in group["tests"].as_array().unwrap() {
            let id = &test["tcId"];
            let (msg, sig) = (hex(&test["message"]), hex(&test["signature"]));
            // A changed key need not be a public key; one that is not is a rejection.
            let verifies = Ed25519PublicKey::from_bytes(&hex(&test["q"])).is_ok_and(|pk| {
                if group["preHash"].as_bool().unwrap() {
                    // No case of these sets gives a context to verify under.
                    pk.as_prehash().verify(&msg, b"", &sig).is_ok()
                } else {
                    pk.verify(&msg, (), &sig).is_ok()
                }
            });
            let answer = answers.iter().find(|t| t["tcId"] == *id).unwrap();
            assert_eq!(verifies, answer["testPassed"].as_bool().unwrap(), "{id}");
            if verifies { accepted += 1 } else { rejected += 1 }
        }
    }
    assert_eq!((accepted, rejected), (2, 8));
}
