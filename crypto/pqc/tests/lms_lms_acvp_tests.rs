//! LMS verification against NIST's ACVP-Server sample vector sets for LMS, in bc-test-data:
//! `LMS-sigVer-1.0` and `LMS-sigVer-SP800-208` in `crypto/acvp/trimmed-samples`, whose cases are to
//! be accepted or refused as their expected results say, and `LMS-sigGen-1.0` and
//! `LMS-sigGen-SP800-208` in `pqc/crypto/lms/acvp`, whose expected results are public keys and
//! signatures, all valid.
//!
//! The keys are bare LMS ones. Each set has two groups, one of LMS_SHA256_M24_H5 with
//! LMOTS_SHA256_N24_W1 and one of LMS_SHA256_M24_H10 with LMOTS_SHA256_N24_W2: two of the 80 pairs
//! SP 800-208, Section 4 allows, and one of its four hash functions. With the files
//! `lms_lms_bc-test-data.rs` reads, signatures of 24 pairs are verified, some of each hash
//! function and none with h of 25.
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), found as
//! the test framework's `test_data_loaders` describes. If it is not present the tests fail.

use std::collections::{BTreeMap, BTreeSet};

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json, hex_field};
use bouncycastle_pqc::lms::LMSPublicKey;

const H5_W1: (&str, &str) = ("LMS_SHA256_M24_H5", "LMOTS_SHA256_N24_W1");
const H10_W2: (&str, &str) = ("LMS_SHA256_M24_H10", "LMOTS_SHA256_N24_W2");

/// One case: the key of its group, and of the prompt and the expected results what each holds of
/// it.
struct Case {
    name: String,
    pk: LMSPublicKey,
    msg: Vec<u8>,
    sig: Vec<u8>,
    /// `testPassed` of a signature verification set; a generated signature is valid.
    valid: bool,
}

fn array<'v>(value: &'v Value, field: &str) -> &'v Vec<Value> {
    value[field].as_array().unwrap_or_else(|| panic!("no array {field}"))
}

/// The one element of `values` whose `field` is `id`.
fn with_id<'v>(values: &'v [Value], field: &str, id: u64) -> &'v Value {
    let mut found = values.iter().filter(|v| v[field].as_u64() == Some(id));
    let value = found.next().unwrap_or_else(|| panic!("no {field} {id}"));
    assert!(found.next().is_none(), "{field} {id} occurs twice");
    value
}

/// The cases of the vector set `set`, `LMS-<mode>-<revision>`, each with its answer. The key is
/// in the prompt of a verification set and in the expected results of a generation set, as is the
/// signature.
fn cases(set: &str) -> Vec<Case> {
    let name: Vec<&str> = set.splitn(3, '-').collect();
    let (dir, verification) = match name[1] {
        "sigVer" => (format!("crypto/acvp/trimmed-samples/{set}"), true),
        "sigGen" => (format!("pqc/crypto/lms/acvp/{set}"), false),
        other => panic!("{set}: mode {other}"),
    };
    let prompt = bc_test_data_json(&dir, "prompt.json");
    let expected = bc_test_data_json(&dir, "expectedResults.json");
    for file in [&prompt, &expected] {
        let fields = ["algorithm", "mode", "revision"].map(|field| file[field].as_str().unwrap());
        assert_eq!(fields.as_slice(), name, "{set}: algorithm, mode and revision");
        assert_eq!(array(file, "testGroups").len(), 2, "{set}: expected 2 groups");
    }

    let mut cases = Vec::new();
    let mut tc_ids = BTreeSet::new();
    for group in array(&prompt, "testGroups") {
        let tg_id = group["tgId"].as_u64().unwrap();
        assert_eq!(group["testType"], "AFT", "{set} group {tg_id}");
        let group_answers = with_id(array(&expected, "testGroups"), "tgId", tg_id);
        let (tests, answers) = (array(group, "tests"), array(group_answers, "tests"));
        assert!(!tests.is_empty(), "{set} group {tg_id}: no cases");
        assert_eq!(tests.len(), answers.len(), "{set} group {tg_id}: cases and answers");
        let pk = hex_field(if verification { group } else { group_answers }, "publicKey", tg_id);
        let pk = LMSPublicKey::from_bytes(&pk).unwrap_or_else(|e| panic!("{set} {tg_id}: {e:?}"));
        assert_eq!(group["lmsMode"], pk.lms_parameters().name(), "{set} group {tg_id}");
        assert_eq!(group["lmOtsMode"], pk.lmots_parameters().name(), "{set} group {tg_id}");

        for test in tests {
            let tc_id = test["tcId"].as_u64().unwrap();
            assert!(tc_ids.insert(tc_id), "{set}: tcId {tc_id} occurs twice");
            let answer = with_id(answers, "tcId", tc_id);
            let msg = hex_field(test, "message", tc_id);
            // The SP800-208 sets give each message's length, in bits, and the 1.0 sets none.
            assert_eq!(
                test.get("messageLength").map(|bits| bits.as_u64().unwrap()),
                (name[2] == "SP800-208").then_some(8 * msg.len() as u64),
                "{set} tcId {tc_id}: messageLength"
            );
            cases.push(Case {
                name: format!("{set} tcId {tc_id}"),
                pk: pk.clone(),
                msg,
                sig: hex_field(if verification { test } else { answer }, "signature", tc_id),
                valid: !verification || answer["testPassed"].as_bool().unwrap(),
            });
        }
    }
    cases
}

/// The verification of `sig`, whole and with the message in pieces, which must agree.
fn verify(case: &Case, sig: &[u8]) -> Result<(), SignatureError> {
    let whole = case.pk.verify(&case.msg, (), sig);
    let pieces = case.pk.create_verifier_for(sig, ()).and_then(|mut verifier| {
        for piece in case.msg.chunks(61) {
            verifier.do_update(piece);
        }
        verifier.do_verify_final()
    });
    assert_eq!(whole, pieces, "{}: whole and in pieces", case.name);
    whole
}

/// How many cases of a pair of parameter sets were accepted, refused when the signature was
/// parsed, and refused when it was verified.
type Tally = (usize, usize, usize);

/// Checks every case of `set` against its answer, and the counts of each pair of parameter sets.
fn check_set(set: &str, expected: [((&str, &str), Tally); 2]) {
    let mut tallies: BTreeMap<(&str, &str), Tally> = BTreeMap::new();
    for case in cases(set) {
        let result = verify(&case, &case.sig);
        assert_eq!(result.is_ok(), case.valid, "{}: {result:?}", case.name);
        let tally = tallies
            .entry((case.pk.lms_parameters().name(), case.pk.lmots_parameters().name()))
            .or_default();
        match result {
            Ok(()) => tally.0 += 1,
            Err(SignatureError::DecodingError(_) | SignatureError::LengthError(_)) => tally.1 += 1,
            Err(SignatureError::SignatureVerificationFailed) => tally.2 += 1,
            Err(other) => panic!("{}: {other:?}", case.name),
        }
        if case.valid {
            // The last byte is of the path to the root.
            let mut changed = case.sig.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert_eq!(
                verify(&case, &changed),
                Err(SignatureError::SignatureVerificationFailed),
                "{}: a changed signature",
                case.name
            );
        }
    }
    assert_eq!(tallies, BTreeMap::from(expected), "{set}: (accepted, not parsed, not verified)");
}

/// Of the three invalid cases of a group, one has the LMS typecode of its signature changed, which
/// is refused at parsing (RFC 8554, Algorithm 6a, step 2g), and the others a changed message and a
/// changed signature, which are refused when the root computed is not the key's.
#[test]
fn signature_verification_1_0() {
    check_set("LMS-sigVer-1.0", [(H5_W1, (1, 1, 2)), (H10_W2, (1, 1, 2))]);
}

/// The invalid cases are as [`signature_verification_1_0`]'s.
#[test]
fn signature_verification_sp800_208() {
    check_set("LMS-sigVer-SP800-208", [(H5_W1, (1, 1, 2)), (H10_W2, (1, 1, 2))]);
}

#[test]
fn signature_generation_1_0() {
    check_set("LMS-sigGen-1.0", [(H5_W1, (10, 0, 0)), (H10_W2, (10, 0, 0))]);
}

/// The 32 signatures of the H5 group are one of each leaf of its tree.
#[test]
fn signature_generation_sp800_208() {
    const SET: &str = "LMS-sigGen-SP800-208";
    check_set(SET, [(H5_W1, (32, 0, 0)), (H10_W2, (10, 0, 0))]);

    // q is the first four bytes of an LMS signature (RFC 8554, Section 5.4).
    let mut leaves: Vec<u32> = cases(SET)
        .iter()
        .filter(|case| case.pk.lms_parameters().name() == H5_W1.0)
        .map(|case| u32::from_be_bytes(case.sig[..4].try_into().unwrap()))
        .collect();
    leaves.sort_unstable();
    assert_eq!(leaves, (0..32).collect::<Vec<u32>>());
}
