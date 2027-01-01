//! The AES self-test's known answers in `src/aes/self_test.rs`, read back out of that source
//! file and compared with the vector files they cite, so that a constant cannot drift from its
//! source: the ACVP ones (`CBC_10`, `CBC_1`, `CTR_501`, `BLOCKS_31`), the Wycheproof ones
//! (`GCM_255`, `GCM_256`, `GCM_513`, `GCM_AAD_511`) and the CAVP ones (`KAT`'s `gcm_*` fields
//! and `GCM_TAIL`). The SP 800-38A Appendix F.2.2 CBC answer is in neither checkout and is not
//! compared here.
//!
//! Requires `bc-test-data` and Wycheproof, found as the test framework's `test_data_loaders`
//! describes; absent, the tests fail.

use bouncycastle_core_test_framework::test_data_loaders::{
    Value, bc_test_data, bc_test_data_json, hex_field, wycheproof_json,
};

const SOURCE: &str = include_str!("../../src/aes/self_test.rs");
const TEST_DATA_DIR: &str = "crypto/aes_tdes_vectors/AES";

/// The bytes of the array `field` of the constant `name` in [`SOURCE`].
fn constant(name: &str, field: &str) -> Vec<u8> {
    let start = SOURCE.find(&format!("\nconst {name}: ")).unwrap_or_else(|| panic!("no {name}"));
    let body = &SOURCE[start..];
    let body = &body[..body.find("\n};").expect("the end of the constant")];
    let open = format!("\n    {field}: [");
    let at = body.find(&open).unwrap_or_else(|| panic!("no {name}.{field}")) + open.len();
    let array = &body[at..];
    let array = &array[..array.find(']').expect("the end of the array")];
    array
        .split(|c: char| c == ',' || c.is_whitespace() || c == '/')
        .filter(|token| !token.is_empty())
        .map(|token| {
            let digits = token.strip_prefix("0x").unwrap_or_else(|| panic!("not a byte: {token}"));
            u8::from_str_radix(digits, 16).unwrap_or_else(|_| panic!("not a byte: {token}"))
        })
        .collect()
}

/// The test case `tc_id` of a vector set's request file with its test group, and its answer in
/// the response file. The files hold one vector set, `vs_id`.
fn case(algorithm: &str, vs_id: u64, tc_id: u64) -> (Value, Value, Value) {
    let req = bc_test_data_json(TEST_DATA_DIR, &format!("{algorithm}.{vs_id}.req.json"));
    let rsp = bc_test_data_json(TEST_DATA_DIR, &format!("{algorithm}.{vs_id}.rsp.json"));
    for file in [&req, &rsp] {
        assert_eq!(file.get(1).and_then(|s| s.get("vsId")).and_then(Value::as_u64), Some(vs_id));
    }
    let find = |file: &Value| -> Vec<(Value, Value)> {
        let groups = file.get(1).and_then(|s| s.get("testGroups")).and_then(Value::as_array);
        let mut found = Vec::new();
        for group in groups.expect("testGroups") {
            for test in group.get("tests").and_then(Value::as_array).expect("tests") {
                if test.get("tcId").and_then(Value::as_u64) == Some(tc_id) {
                    found.push((group.clone(), test.clone()));
                }
            }
        }
        found
    };
    let (mut asked, mut answered) = (find(&req), find(&rsp));
    assert_eq!((asked.len(), answered.len()), (1, 1), "{algorithm} tcId {tc_id}");
    let (group, test) = asked.remove(0);
    (group, test, answered.remove(0).1)
}

/// Asserts that `group` is test group `tg_id`: `test_type`, decryption, a 128-bit key.
fn assert_group(group: &Value, tg_id: u64, test_type: &str) {
    assert_eq!(group.get("tgId").and_then(Value::as_u64), Some(tg_id));
    assert_eq!(group.get("testType").and_then(Value::as_str), Some(test_type));
    assert_eq!(group.get("direction").and_then(Value::as_str), Some("decrypt"));
    assert_eq!(group.get("keyLen").and_then(Value::as_u64), Some(128));
}

#[test]
fn the_acvp_constants_are_the_vector_files() {
    let mut compared = 0;

    // ACVP-AES-CBC 4014528, test group 28: tcId 2118 is ten blocks and tcId 2109 one.
    for (name, tc_id, len) in [("CBC_10", 2118, 160), ("CBC_1", 2109, 16)] {
        let (group, test, answer) = case("ACVP-AES-CBC", 4014528, tc_id);
        assert_group(&group, 28, "AFT");
        assert_eq!(constant(name, "key"), hex_field(&test, "key", tc_id), "{name}.key");
        assert_eq!(constant(name, "iv"), hex_field(&test, "iv", tc_id), "{name}.iv");
        assert_eq!(constant(name, "ct"), hex_field(&test, "ct", tc_id), "{name}.ct");
        assert_eq!(constant(name, "pt"), hex_field(&answer, "pt", tc_id), "{name}.pt");
        assert_eq!(constant(name, "ct").len(), len, "{name}");
        compared += 4;
    }

    // ACVP-AES-CTR 4014537, test group 10, tcId 64: the first 501 of its 16000 bytes.
    let (group, test, answer) = case("ACVP-AES-CTR", 4014537, 64);
    assert_group(&group, 10, "CTR");
    assert_eq!(group.get("incremental").and_then(Value::as_bool), Some(true));
    assert_eq!(group.get("overflow").and_then(Value::as_bool), Some(false));
    let (ct, pt) = (hex_field(&test, "ct", 64), hex_field(&answer, "pt", 64));
    assert_eq!((ct.len(), pt.len()), (16000, 16000));
    assert_eq!(constant("CTR_501", "key"), hex_field(&test, "key", 64), "CTR_501.key");
    assert_eq!(constant("CTR_501", "iv"), hex_field(&test, "iv", 64), "CTR_501.iv");
    assert_eq!(constant("CTR_501", "ct"), ct[..501], "CTR_501.ct");
    assert_eq!(constant("CTR_501", "pt"), pt[..501], "CTR_501.pt");
    compared += 4;

    // The same test case: the forward cipher of its first thirty-one counter blocks is the XOR
    // of their ciphertext and plaintext (SP 800-38A Sec 6.5).
    let out: Vec<u8> = ct.iter().zip(&pt).take(31 * 16).map(|(c, p)| c ^ p).collect();
    assert_eq!(constant("BLOCKS_31", "key"), hex_field(&test, "key", 64), "BLOCKS_31.key");
    assert_eq!(constant("BLOCKS_31", "iv"), hex_field(&test, "iv", 64), "BLOCKS_31.iv");
    assert_eq!(constant("BLOCKS_31", "out"), out, "BLOCKS_31.out");
    compared += 3;

    assert_eq!(compared, 15, "three constants of four arrays and one of three");
}

/// The Wycheproof AES-GCM constants: valid cases with a 128-bit key, a 96-bit IV and a 128-bit
/// tag, of the AAD and message lengths given.
#[test]
fn the_wycheproof_constants_are_the_wycheproof_cases() {
    let doc = wycheproof_json("aes_gcm_test.json");
    let mut compared = 0;
    for (name, tc_id, aad_len, len) in [
        ("GCM_255", 21, 0, 255),
        ("GCM_256", 22, 0, 256),
        ("GCM_513", 26, 0, 513),
        ("GCM_AAD_511", 36, 511, 20),
    ] {
        let mut found = Vec::new();
        for group in doc.get("testGroups").and_then(Value::as_array).expect("testGroups") {
            for test in group.get("tests").and_then(Value::as_array).expect("tests") {
                if test.get("tcId").and_then(Value::as_u64) == Some(tc_id) {
                    found.push((group, test));
                }
            }
        }
        let [(group, test)] = found[..] else {
            panic!("tcId {tc_id} appears {} times", found.len())
        };
        assert_eq!(group.get("keySize").and_then(Value::as_u64), Some(128));
        assert_eq!(group.get("ivSize").and_then(Value::as_u64), Some(96));
        assert_eq!(group.get("tagSize").and_then(Value::as_u64), Some(128));
        assert_eq!(test.get("result").and_then(Value::as_str), Some("valid"));
        for (field, theirs, field_len) in [
            ("key", "key", 16),
            ("iv", "iv", 12),
            ("aad", "aad", aad_len),
            ("pt", "msg", len),
            ("ct", "ct", len),
            ("tag", "tag", 16),
        ] {
            let ours = constant(name, field);
            assert_eq!(ours.len(), field_len, "{name}.{field}");
            assert_eq!(ours, hex_field(test, theirs, tc_id), "{name}.{field}");
            compared += 1;
        }
    }
    assert_eq!(compared, 24, "four constants of six arrays");
}

/// The value of `name` in the `Count = 0` case of the group of CAVP's `gcmEncryptExtIV128.rsp`
/// with a 128-bit key, a 96-bit IV, 128 bits of AAD, a 128-bit tag and `pt_bits` of plaintext.
fn cavp_gcm_field(rsp: &str, pt_bits: usize, name: &str) -> Vec<u8> {
    let header = format!(
        "[Keylen = 128]\n[IVlen = 96]\n[PTlen = {pt_bits}]\n[AADlen = 128]\n[Taglen = 128]\n"
    );
    let mut groups = rsp.match_indices(&header);
    let (at, _) = groups.next().unwrap_or_else(|| panic!("no group with PTlen = {pt_bits}"));
    assert!(groups.next().is_none(), "the group with PTlen = {pt_bits} appears twice");
    let case = rsp[at + header.len()..].trim_start();
    let case = case.strip_prefix("Count = 0\n").expect("the group's first case is Count = 0");
    let case = &case[..case.find("\n\n").expect("the end of the case")];
    let prefix = format!("{name} = ");
    let mut values = case.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = values.next().unwrap_or_else(|| panic!("no {name}"));
    assert!(values.next().is_none(), "{name} appears twice");
    assert_eq!(value.len() % 2, 0, "{name}");
    let byte = |at| u8::from_str_radix(&value[at..at + 2], 16);
    (0..value.len()).step_by(2).map(|at| byte(at).expect("a hex digit pair")).collect()
}

/// The CAVP constants: the `gcm_*` fields of `KAT` (one block) and `GCM_TAIL` (51 bytes).
#[test]
fn the_cavp_constants_are_the_cavp_cases() {
    let rsp = bc_test_data("crypto/aes_tdes_vectors/GCM/cavp", "gcmEncryptExtIV128.rsp");
    let rsp = rsp.replace("\r\n", "\n");
    let fields = [("key", "Key", 16), ("iv", "IV", 12), ("aad", "AAD", 16), ("tag", "Tag", 16)];
    let mut compared = 0;
    for (constant_name, prefix, pt_bits) in [("KAT", "gcm_", 128), ("GCM_TAIL", "", 408)] {
        let texts = [("pt", "PT", pt_bits / 8), ("ct", "CT", pt_bits / 8)];
        for (field, theirs, len) in fields.into_iter().chain(texts) {
            let field = format!("{prefix}{field}");
            let ours = constant(constant_name, &field);
            assert_eq!(ours.len(), len, "{constant_name}.{field}");
            assert_eq!(ours, cavp_gcm_field(&rsp, pt_bits, theirs), "{constant_name}.{field}");
            compared += 1;
        }
    }
    assert_eq!(compared, 12, "two cases of six arrays");
}
