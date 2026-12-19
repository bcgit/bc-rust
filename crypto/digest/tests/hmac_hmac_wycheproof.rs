//! Known-answer tests against Project Wycheproof's `testvectors_v1/hmac_*_test.json` for every
//! HMAC this library instantiates that has a file there: SHA-1, SHA-224/256/384/512,
//! SHA-512/224, SHA-512/256, SHA3-224/256/384/512 and SM3.
//!
//! Requires the Wycheproof repository (https://github.com/C2SP/wycheproof), found as the test
//! framework's `test_data_loaders` describes. If the files are absent the tests fail.
//!
//! Each file has full-length-tag groups and truncated-tag groups (half the output length). A
//! full-length tag is checked through the key's `verify`. A truncated tag is the prefix of the
//! full tag the key's `mac` gives; the verifier takes only the full length, so it has nothing to
//! say about one.

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey, MACVerificationKey};
use bouncycastle_core_test_framework::test_data_loaders::{
    Value, hex_field, wycheproof_json, wycheproof_number_of_tests,
};
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use bouncycastle_digest::sm3::SM3;

/// The longest key in any of the files is 65 bytes.
const MAX_KEY_LEN: usize = 128;

/// Runs every case in one `hmac_*_test.json` file through `HMACKey<H>`, whose tags are `N` bytes.
fn run<const N: usize, H>(filename: &str, algorithm: &str)
where
    H: HMACParams<MACKey = KeyMaterial<N>>,
{
    let doc = wycheproof_json(filename);

    assert_eq!(doc.get("algorithm").and_then(Value::as_str), Some(algorithm), "{filename}");

    let (mut full, mut truncated, mut invalid) = (0usize, 0usize, 0usize);
    for group in doc.get("testGroups").and_then(Value::as_array).expect("testGroups") {
        let tag_len = group.get("tagSize").and_then(Value::as_u64).expect("tagSize") as usize / 8;

        for test in group.get("tests").and_then(Value::as_array).expect("tests") {
            let tc_id = test.get("tcId").and_then(Value::as_u64).expect("tcId");
            let msg = hex_field(test, "msg", tc_id);
            let tag = hex_field(test, "tag", tc_id);
            let valid = match test.get("result").and_then(Value::as_str).expect("result") {
                "valid" => true,
                "invalid" => false,
                other => panic!("{filename} tcId {tc_id}: unexpected result {other}"),
            };
            // Some keys are shorter than the hash's security strength (128-bit keys for
            // HMAC-SHA-512, say); the key-strength policy is tested in `hmac_hmac_tests.rs`.
            let material = KeyMaterial::<MAX_KEY_LEN>::from_bytes_as_type(
                &hex_field(test, "key", tc_id),
                KeyType::MACKey,
            )
            .expect("a MAC key");
            let key = HMACKey::<H>::from_key_material_allow_weak(&material).expect("an HMAC key");

            let ctx = format!("{filename} tcId {tc_id}");
            if let Ok(tag) = <[u8; N]>::try_from(tag.as_slice()) {
                assert_eq!(tag_len, N, "{ctx}: a full-length group");
                assert_eq!(key.verify(&msg, &tag).is_ok(), valid, "{ctx}: verify");
                if valid {
                    assert_eq!(key.mac(&msg), tag, "{ctx}: mac");
                }
                full += 1;
            } else {
                assert_eq!(tag.len(), tag_len, "{ctx}");
                assert_eq!(key.mac(&msg)[..tag_len] == tag[..], valid, "{ctx}: truncated tag");
                truncated += 1;
            }
            invalid += usize::from(!valid);
        }
    }

    println!(
        "Wycheproof {algorithm}: {} cases ({full} full-length, {truncated} truncated; \
         {invalid} invalid)",
        full + truncated
    );
    assert!(full > 0 && truncated > 0 && invalid > 0, "{filename}: expected every kind of case");
    assert_eq!(full + truncated, wycheproof_number_of_tests(&doc, filename), "{filename}");
}

#[test]
fn wycheproof_hmac_sha1() {
    run::<20, SHA1>("hmac_sha1_test.json", "HMACSHA1");
}

#[test]
fn wycheproof_hmac_sha224() {
    run::<28, SHA224>("hmac_sha224_test.json", "HMACSHA224");
}

#[test]
fn wycheproof_hmac_sha256() {
    run::<32, SHA256>("hmac_sha256_test.json", "HMACSHA256");
}

#[test]
fn wycheproof_hmac_sha384() {
    run::<48, SHA384>("hmac_sha384_test.json", "HMACSHA384");
}

#[test]
fn wycheproof_hmac_sha512() {
    run::<64, SHA512>("hmac_sha512_test.json", "HMACSHA512");
}

#[test]
fn wycheproof_hmac_sha512_224() {
    run::<28, SHA512_224>("hmac_sha512_224_test.json", "HMACSHA512/224");
}

#[test]
fn wycheproof_hmac_sha512_256() {
    run::<32, SHA512_256>("hmac_sha512_256_test.json", "HMACSHA512/256");
}

#[test]
fn wycheproof_hmac_sha3_224() {
    run::<28, SHA3_224>("hmac_sha3_224_test.json", "HMACSHA3-224");
}

#[test]
fn wycheproof_hmac_sha3_256() {
    run::<32, SHA3_256>("hmac_sha3_256_test.json", "HMACSHA3-256");
}

#[test]
fn wycheproof_hmac_sha3_384() {
    run::<48, SHA3_384>("hmac_sha3_384_test.json", "HMACSHA3-384");
}

#[test]
fn wycheproof_hmac_sha3_512() {
    run::<64, SHA3_512>("hmac_sha3_512_test.json", "HMACSHA3-512");
}

#[test]
fn wycheproof_hmac_sm3() {
    run::<32, SM3>("hmac_sm3_test.json", "HMACSM3");
}
