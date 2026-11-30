//! Known-answer tests against Project Wycheproof's `testvectors_v1/x25519_test.json`.
//!
//! Requires the Wycheproof repository (https://github.com/C2SP/wycheproof) to be cloned alongside
//! this repository, i.e. at `../wycheproof` relative to the root of this git project. If it is
//! absent the tests print a warning and pass, matching the convention used by the other vector
//! suites.
//!
//! Every case is either `valid` or `acceptable`, and every case has an expected shared secret, so
//! each one is checked for exact output. The `acceptable` cases are low-order, twist and
//! non-canonical public keys, which RFC 7748 Section 5 requires to be processed rather than
//! rejected. The exception is those whose shared secret is all zeros (flag `ZeroSharedSecret`),
//! which the agreement refuses as `KeyAgreementError::AgreementFailed`.

use bouncycastle_core::traits::KeyPairFromSeed;

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::KeyAgreementError;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_core_test_framework::test_data_loaders::{Value, hex_field, wycheproof_json};
use bouncycastle_ec::x25519::{PK_LEN, SK_LEN, X25519PrivateKey, X25519PublicKey};

#[test]
fn wycheproof_x25519() {
    let filename = "x25519_test.json";
    let Some(doc) = wycheproof_json(filename) else { return };

    assert_eq!(doc.get("algorithm").and_then(Value::as_str), Some("XDH"), "{filename}");

    let (mut valid, mut acceptable, mut zero_shared) = (0usize, 0usize, 0usize);
    for group in doc.get("testGroups").and_then(Value::as_array).expect("testGroups") {
        assert_eq!(group.get("curve").and_then(Value::as_str), Some("curve25519"), "{filename}");

        for test in group.get("tests").and_then(Value::as_array).expect("tests") {
            let tc_id = test.get("tcId").and_then(Value::as_u64).expect("tcId");
            let ctx = format!("{filename} tcId {tc_id}");
            match test.get("result").and_then(Value::as_str).expect("result") {
                "valid" => valid += 1,
                "acceptable" => acceptable += 1,
                other => panic!("{ctx}: unexpected result {other}"),
            }

            let k: [u8; SK_LEN] =
                hex_field(test, "private", tc_id).try_into().expect("a 32-byte private key");
            let u: [u8; PK_LEN] =
                hex_field(test, "public", tc_id).try_into().expect("a 32-byte public key");
            let shared = hex_field(test, "shared", tc_id);

            let (k, u) = (sk_from_bytes(&k), X25519PublicKey::from_bytes(&u).unwrap());
            match k.agree(&u, RawSharedSecret) {
                Ok(r) => assert_eq!(r.ref_to_bytes(), shared.as_slice(), "{ctx}: shared secret"),
                Err(KeyAgreementError::AgreementFailed) => {
                    assert!(shared.iter().all(|&b| b == 0), "{ctx}: rejected a non-zero secret");
                    zero_shared += 1;
                }
                Err(e) => panic!("{ctx}: unexpected error {e:?}"),
            }
        }
    }

    println!(
        "Wycheproof X25519: {} cases ({valid} valid, {acceptable} acceptable; \
         {zero_shared} with an all-zero shared secret)",
        valid + acceptable
    );
    assert!(
        valid > 0 && acceptable > 0 && zero_shared > 0,
        "{filename}: expected every kind of case"
    );
}

/// A private key from its 32 bytes, via [`keygen_from_seed`].
fn sk_from_bytes(bytes: &[u8]) -> X25519PrivateKey {
    let seed = KeyMaterial256::from_bytes_as_type(bytes, KeyType::Seed).unwrap();
    X25519PrivateKey::from_seed(&seed).unwrap().1
}
