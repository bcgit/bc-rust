//! PBKDF2 against Wycheproof's `pbkdf2_hmacsha*_test.json` and NIST ACVP's `PBKDF-1.0`.
//!
//! Wycheproof: the SHA-224, SHA-256, SHA-384 and SHA-512 files, every case of which is valid;
//! the SHA-256 file includes RFC 7914's vectors. The SHA-1 file, which holds RFC 6070's, is
//! counted and not run: the library's release has no SHA-1. Without a Wycheproof checkout or a
//! copy of a file in bc-test-data the test fails.
//!
//! ACVP: ACVP-Server's `gen-val/json-files/PBKDF-1.0`, in `bc-test-data/crypto/acvp`, 50 cases
//! over HMAC-SHA2-224 with up to 10,000 iterations. A missing `bc-test-data` checkout fails
//! that test rather than skipping it. And `trimmed-samples/PBKDF-1.0-live` there, 30 cases of the
//! ACVP demo server's over each SHA-2 and SHA-3 hash (its README has where they are from).
//!
//! A case whose password is under 14 bytes is derived through
//! `hazmat::derive_key_allow_weak_out`, since with the `fips` feature the ordinary derivation
//! refuses one; the rest go through `PBKDF2::derive_key_out`.

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core_test_framework::test_data_loaders::{
    Value, bc_test_data_json, wycheproof_json,
};
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::pbkdf2::PBKDF2;
use bouncycastle_digest::pbkdf2::hazmat::derive_key_allow_weak_out;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512, SHA512_224, SHA512_256};
use bouncycastle_digest::sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};
use core::num::NonZeroU32;
use std::collections::HashMap;

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    if s.is_empty() { Vec::new() } else { bouncycastle_core::hex::decode(s).unwrap() }
}

/// The shortest password the ordinary derivation takes with the `fips` feature.
const MIN_PASSWORD_LEN: usize = 14;

fn derive<H: HMACParams>(password: &[u8], salt: &[u8], iterations: u64, len: usize) -> Vec<u8> {
    let short = password.len() < MIN_PASSWORD_LEN;
    let password = KeyMaterial::<512>::from_bytes_as_type(password, KeyType::Unknown).unwrap();
    let iterations = NonZeroU32::new(u32::try_from(iterations).unwrap()).unwrap();
    let mut out = KeyMaterial::<512>::new();
    let written = if short {
        derive_key_allow_weak_out::<H>(&password, salt, iterations, len, &mut out)
    } else {
        PBKDF2::<H>::derive_key_out(&password, salt, iterations, len, &mut out)
    };
    assert_eq!(written, Ok(len));
    out.ref_to_bytes().to_vec()
}

/// Runs one Wycheproof file and returns the number of cases run.
fn wycheproof<H: HMACParams>(filename: &str) -> usize {
    let file = wycheproof_json(filename);
    let mut run = 0usize;
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let tc_id = test["tcId"].as_u64().unwrap();
            assert_eq!(test["result"], "valid", "tcId {tc_id}: these files hold valid cases only");
            let len = test["dkLen"].as_u64().unwrap() as usize;
            let got = derive::<H>(
                &hex(&test["password"]),
                &hex(&test["salt"]),
                test["iterationCount"].as_u64().unwrap(),
                len,
            );
            assert_eq!(got, hex(&test["dk"]), "{filename} tcId {tc_id}");
            run += 1;
        }
    }
    assert_eq!(run as u64, file["numberOfTests"].as_u64().unwrap(), "{filename}");
    run
}

#[test]
fn wycheproof_pbkdf2() {
    let sha224 = wycheproof::<SHA224>("pbkdf2_hmacsha224_test.json");
    let sha256 = wycheproof::<SHA256>("pbkdf2_hmacsha256_test.json");
    let sha384 = wycheproof::<SHA384>("pbkdf2_hmacsha384_test.json");
    let sha512 = wycheproof::<SHA512>("pbkdf2_hmacsha512_test.json");
    assert_eq!((sha224, sha256, sha384, sha512), (58, 60, 58, 58));
    // Counted, not run: no SHA-1 on the release.
    let sha1 = wycheproof_json("pbkdf2_hmacsha1_test.json");
    assert_eq!(sha1["numberOfTests"], 64);
}

/// Runs one ACVP `PBKDF` set, the HMAC of each group being the one `derive_group` is given, and
/// returns the number of groups, the HMAC and `tcId` of each case run, in the file's order, and
/// how many of the cases have a password under [`MIN_PASSWORD_LEN`].
fn acvp(
    set: &str,
    derive_group: fn(&str, &[u8], &[u8], u64, usize) -> Vec<u8>,
) -> (usize, Vec<(String, u64)>, usize) {
    let get = |filename: &str| bc_test_data_json(set, filename);
    let (prompt, expected) = (get("prompt.json"), get("expectedResults.json"));
    let mut answers = HashMap::new();
    for group in expected["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            answers.insert(test["tcId"].as_u64().unwrap(), hex(&test["derivedKey"]));
        }
    }
    let groups = prompt["testGroups"].as_array().unwrap();
    let mut run = Vec::new();
    let mut short = 0;
    for group in groups {
        assert_eq!(group["testType"], "AFT");
        let hmac_alg = group["hmacAlg"].as_str().unwrap();
        for test in group["tests"].as_array().unwrap() {
            let tc_id = test["tcId"].as_u64().unwrap();
            let bits = test["keyLen"].as_u64().unwrap() as usize;
            assert_eq!(bits % 8, 0, "tcId {tc_id}");
            // The password is given as text, the salt as hex.
            let password = test["password"].as_str().unwrap().as_bytes();
            short += usize::from(password.len() < MIN_PASSWORD_LEN);
            let got = derive_group(
                hmac_alg,
                password,
                &hex(&test["salt"]),
                test["iterationCount"].as_u64().unwrap(),
                bits / 8,
            );
            assert_eq!(got, answers[&tc_id], "{set} {hmac_alg} tcId {tc_id}");
            run.push((hmac_alg.to_string(), tc_id));
        }
    }
    assert_eq!(run.len(), answers.len(), "{set}: an answer for every case and no other");
    (groups.len(), run, short)
}

#[test]
fn acvp_pbkdf_1_0() {
    let (groups, run, short) = acvp("crypto/acvp/PBKDF-1.0", |hmac_alg, password, salt, c, len| {
        assert_eq!(hmac_alg, "SHA2-224", "the set holds one HMAC");
        derive::<SHA224>(password, salt, c, len)
    });
    assert_eq!((groups, run.len(), short), (1, 50, 6));
}

/// The set of the ACVP demo server's that covers every hash: three cases over each of the six
/// SHA-2 and the four SHA-3 hashes, in that order, the PBKDF2 self-test's vector among them.
#[test]
fn acvp_pbkdf_1_0_live() {
    const HMAC_ALGS: [&str; 10] = [
        "SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256", "SHA3-224",
        "SHA3-256", "SHA3-384", "SHA3-512",
    ];
    let (groups, run, short) =
        acvp("crypto/acvp/trimmed-samples/PBKDF-1.0-live", |hmac_alg, password, salt, c, len| {
            match hmac_alg {
                "SHA2-224" => derive::<SHA224>(password, salt, c, len),
                "SHA2-256" => derive::<SHA256>(password, salt, c, len),
                "SHA2-384" => derive::<SHA384>(password, salt, c, len),
                "SHA2-512" => derive::<SHA512>(password, salt, c, len),
                "SHA2-512/224" => derive::<SHA512_224>(password, salt, c, len),
                "SHA2-512/256" => derive::<SHA512_256>(password, salt, c, len),
                "SHA3-224" => derive::<SHA3_224>(password, salt, c, len),
                "SHA3-256" => derive::<SHA3_256>(password, salt, c, len),
                "SHA3-384" => derive::<SHA3_384>(password, salt, c, len),
                "SHA3-512" => derive::<SHA3_512>(password, salt, c, len),
                other => panic!("an HMAC the set did not hold: {other}"),
            }
        });
    assert_eq!((groups, run.len(), short), (10, 30, 2));
    // Three cases of each hash, none left out for another's.
    let seen: Vec<&str> = run.iter().map(|(alg, _)| alg.as_str()).collect();
    let expected: Vec<&str> = HMAC_ALGS.iter().flat_map(|alg| [*alg; 3]).collect();
    assert_eq!(seen, expected);
    // `pbkdf2::self_test`'s known answer is this case.
    assert!(run.contains(&("SHA2-256".to_string(), 20)), "tcId 20, the self-test's vector");
}
