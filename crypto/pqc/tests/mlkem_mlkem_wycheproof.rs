//! Test against the project wycheproof repo available at:
//!     https://github.com/C2SP/wycheproof
//! Requires the wycheproof repository, found as the test framework's `test_data_loaders` describes.
//!
//! This test file exercises the following test sets:
//!
//!  * mlkem_512_encaps_test.json
//!  * mlkem_512_keygen_seed_test.json
//!  * mlkem_512_semi_expanded_decaps_test.json
//!  * mlkem_512_test.json
//!  * mlkem_768_encaps_test.json
//!  * mlkem_768_keygen_seed_test.json
//!  * mlkem_768_semi_expanded_decaps_test.json
//!  * mlkem_768_test.json
//!  * mlkem_1024_encaps_test.json
//!  * mlkem_1024_keygen_seed_test.json
//!  * mlkem_1024_semi_expanded_decaps_test.json
//!  * mlkem_1024_test.json

#![allow(dead_code)]

use bouncycastle_core::traits::KeyPairFromSeed;

use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hex;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterial512, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::{
    Value, wycheproof_json, wycheproof_number_of_tests,
};
use bouncycastle_pqc::mlkem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::mlkem::{
    MLKEM512_CT_LEN, MLKEM512PrivateKey, MLKEM512PublicKey, MLKEM768_CT_LEN, MLKEM768PrivateKey,
    MLKEM768PublicKey, MLKEM1024_CT_LEN, MLKEM1024PrivateKey, MLKEM1024PublicKey,
};

/// `m` as `EncapsWithRandomness` takes it: typed [`KeyType::Seed`] at 256 bits, inside the
/// hazardous window, since nothing of the library's vouches for a vector's bytes.
fn randomness(m: [u8; 32]) -> KeyMaterial256 {
    let mut randomness = KeyMaterial256::new();
    do_hazardous_operations(&mut randomness, |r| {
        r.set_bytes_as_type(&m, KeyType::Seed)?;
        r.set_security_strength(SecurityStrength::_256bit)
    })
    .unwrap();
    randomness
}

#[test]
fn mlkem_512_encaps_test() {
    let json = wycheproof_json("mlkem_512_encaps_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_512_encaps_test.json");
    let test_cases = MLKEMEncapsTestCase::parse(json, ParameterSet::Mlkem512);
    assert_eq!(test_cases.len(), expected, "mlkem_512_encaps_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem512();
    }

    println!("mlkem_512_encaps_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_512_keygen_seed_test() {
    let json = wycheproof_json("mlkem_512_keygen_seed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_512_keygen_seed_test.json");
    let test_cases = MLKEMKeygenSeedTestCase::parse(json, ParameterSet::Mlkem512);
    assert_eq!(test_cases.len(), expected, "mlkem_512_keygen_seed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem512();
    }

    println!("mlkem_512_keygen_seed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_512_semi_expanded_decaps_test() {
    let json = wycheproof_json("mlkem_512_semi_expanded_decaps_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_512_semi_expanded_decaps_test.json");
    let test_cases = MLKEMSemiExpandedDecapsTestCase::parse(json, ParameterSet::Mlkem512);
    assert_eq!(
        test_cases.len(),
        expected,
        "mlkem_512_semi_expanded_decaps_test.json: numberOfTests"
    );

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem512();
    }

    println!("mlkem_512_semi_expanded_decaps_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_512_test() {
    let json = wycheproof_json("mlkem_512_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_512_test.json");
    let test_cases = MLKEMTestCase::parse(json, ParameterSet::Mlkem512);
    assert_eq!(test_cases.len(), expected, "mlkem_512_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem512();
    }

    println!("mlkem_512_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_768_encaps_test() {
    let json = wycheproof_json("mlkem_768_encaps_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_768_encaps_test.json");
    let test_cases = MLKEMEncapsTestCase::parse(json, ParameterSet::Mlkem768);
    assert_eq!(test_cases.len(), expected, "mlkem_768_encaps_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem768();
    }

    println!("mlkem_768_encaps_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_768_keygen_seed_test() {
    let json = wycheproof_json("mlkem_768_keygen_seed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_768_keygen_seed_test.json");
    let test_cases = MLKEMKeygenSeedTestCase::parse(json, ParameterSet::Mlkem768);
    assert_eq!(test_cases.len(), expected, "mlkem_768_keygen_seed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem768();
    }

    println!("mlkem_768_keygen_seed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_768_semi_expanded_decaps_test() {
    let json = wycheproof_json("mlkem_768_semi_expanded_decaps_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_768_semi_expanded_decaps_test.json");
    let test_cases = MLKEMSemiExpandedDecapsTestCase::parse(json, ParameterSet::Mlkem768);
    assert_eq!(
        test_cases.len(),
        expected,
        "mlkem_768_semi_expanded_decaps_test.json: numberOfTests"
    );

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem768();
    }

    println!("mlkem_768_semi_expanded_decaps_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_768_test() {
    let json = wycheproof_json("mlkem_768_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_768_test.json");
    let test_cases = MLKEMTestCase::parse(json, ParameterSet::Mlkem768);
    assert_eq!(test_cases.len(), expected, "mlkem_768_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem768();
    }

    println!("mlkem_768_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_1024_encaps_test() {
    let json = wycheproof_json("mlkem_1024_encaps_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_1024_encaps_test.json");
    let test_cases = MLKEMEncapsTestCase::parse(json, ParameterSet::Mlkem1024);
    assert_eq!(test_cases.len(), expected, "mlkem_1024_encaps_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem1024();
    }

    println!("mlkem_1024_encaps_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_1024_keygen_seed_test() {
    let json = wycheproof_json("mlkem_1024_keygen_seed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_1024_keygen_seed_test.json");
    let test_cases = MLKEMKeygenSeedTestCase::parse(json, ParameterSet::Mlkem1024);
    assert_eq!(test_cases.len(), expected, "mlkem_1024_keygen_seed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem1024();
    }

    println!("mlkem_1024_keygen_seed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_1024_semi_expanded_decaps_test() {
    let json = wycheproof_json("mlkem_1024_semi_expanded_decaps_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_1024_semi_expanded_decaps_test.json");
    let test_cases = MLKEMSemiExpandedDecapsTestCase::parse(json, ParameterSet::Mlkem1024);
    assert_eq!(
        test_cases.len(),
        expected,
        "mlkem_1024_semi_expanded_decaps_test.json: numberOfTests"
    );

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem1024();
    }

    println!("mlkem_1024_semi_expanded_decaps_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mlkem_1024_test() {
    let json = wycheproof_json("mlkem_1024_test.json");
    let expected = wycheproof_number_of_tests(&json, "mlkem_1024_test.json");
    let test_cases = MLKEMTestCase::parse(json, ParameterSet::Mlkem1024);
    assert_eq!(test_cases.len(), expected, "mlkem_1024_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mlkem1024();
    }

    println!("mlkem_1024_test: all {} test cases passed.", num_test_cases);
}

/* Structs for holding test data */

#[derive(Clone, Debug, PartialEq)]
enum ParameterSet {
    Mlkem512,
    Mlkem768,
    Mlkem1024,
}

#[derive(Clone)]
struct MLKEMEncapsTestCase {
    parameter_set: ParameterSet,
    tc_id: u32,
    comment: String,
    m: String,
    ek: String,
    c: String,
    k: String,
    result: String,
}

impl MLKEMEncapsTestCase {
    fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            tc_id: 0,
            comment: String::new(),
            m: String::new(),
            ek: String::new(),
            c: String::new(),
            k: String::new(),
            result: String::new(),
        }
    }

    fn parse(json: Value, parameter_set: ParameterSet) -> Vec<Self> {
        let mut test_cases = Vec::<Self>::new();

        let groups = json["testGroups"].as_array().expect("testGroups is not an array");
        for group in groups {
            let tests = group["tests"].as_array().expect("tests is not an array");
            for test in tests {
                test_cases.push(Self {
                    parameter_set: parameter_set.clone(),
                    tc_id: test["tcId"].as_u64().expect("tcId missing") as u32,
                    comment: test["comment"].as_str().unwrap_or("").to_string(),
                    m: test["m"].as_str().unwrap_or("").to_string(),
                    ek: test["ek"].as_str().unwrap_or("").to_string(),
                    c: test["c"].as_str().unwrap_or("").to_string(),
                    k: test["K"].as_str().unwrap_or("").to_string(),
                    result: test["result"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        test_cases
    }

    fn run_mlkem512(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem512);

        /* Load the key */

        let ek = match MLKEM512PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()) {
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e);
                }
            }
            Ok(pk) => pk,
        };

        /* Perform the deterministic encaps and compare results */

        let (ct, k) = ek
            .encaps_with_randomness(&randomness(hex::decode(&self.m).unwrap().try_into().unwrap()))
            .unwrap();

        if self.result == "valid" {
            assert_eq!(k.ref_to_bytes(), hex::decode(&self.k).unwrap().as_slice());
            assert_eq!(ct, hex::decode(&self.c).unwrap().as_slice());
        } else {
            // is there anything to test here?
        }
    }

    fn run_mlkem768(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem768);

        /* Load the key */

        let ek = match MLKEM768PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()) {
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e);
                }
            }
            Ok(pk) => pk,
        };

        /* Perform the deterministic encaps and compare results */

        let (ct, k) = ek
            .encaps_with_randomness(&randomness(hex::decode(&self.m).unwrap().try_into().unwrap()))
            .unwrap();

        if self.result == "valid" {
            assert_eq!(k.ref_to_bytes(), hex::decode(&self.k).unwrap().as_slice());
            assert_eq!(ct, hex::decode(&self.c).unwrap().as_slice());
        } else {
            // is there anything to test here?
        }
    }

    fn run_mlkem1024(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem1024);

        /* Load the key */

        let ek = match MLKEM1024PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()) {
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e);
                }
            }
            Ok(pk) => pk,
        };

        /* Perform the deterministic encaps and compare results */

        let (ct, k) = ek
            .encaps_with_randomness(&randomness(hex::decode(&self.m).unwrap().try_into().unwrap()))
            .unwrap();

        if self.result == "valid" {
            assert_eq!(k.ref_to_bytes(), hex::decode(&self.k).unwrap().as_slice());
            assert_eq!(ct, hex::decode(&self.c).unwrap().as_slice());
        } else {
            // is there anything to test here?
        }
    }
}

#[derive(Clone)]
struct MLKEMKeygenSeedTestCase {
    parameter_set: ParameterSet,
    tc_id: u32,
    comment: String,
    seed: String,
    ek: String,
    dk: String,
    result: String,
}

impl MLKEMKeygenSeedTestCase {
    fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            tc_id: 0,
            comment: String::new(),
            seed: String::new(),
            ek: String::new(),
            dk: String::new(),
            result: String::new(),
        }
    }

    fn parse(json: Value, parameter_set: ParameterSet) -> Vec<Self> {
        let mut test_cases = Vec::<Self>::new();

        let groups = json["testGroups"].as_array().expect("testGroups is not an array");
        for group in groups {
            let tests = group["tests"].as_array().expect("tests is not an array");
            for test in tests {
                test_cases.push(Self {
                    parameter_set: parameter_set.clone(),
                    tc_id: test["tcId"].as_u64().expect("tcId missing") as u32,
                    comment: test["comment"].as_str().unwrap_or("").to_string(),
                    seed: test["seed"].as_str().unwrap_or("").to_string(),
                    ek: test["ek"].as_str().unwrap_or("").to_string(),
                    dk: test["dk"].as_str().unwrap_or("").to_string(),
                    result: test["result"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        test_cases
    }

    fn run_mlkem512(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem512);

        // currently, the wycheproof tests contain only valid tests, so just run them; no errors to check

        let seed =
            KeyMaterial512::from_bytes_as_type(&hex::decode(&self.seed).unwrap(), KeyType::Seed)
                .unwrap();

        let (ek, dk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();

        assert_eq!(ek, MLKEM512PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()).unwrap());
        assert_eq!(&ek.encode(), hex::decode(&self.ek).unwrap().as_slice());

        assert_eq!(dk, MLKEM512PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap()).unwrap());
        assert_eq!(&dk.encode(), hex::decode(&self.dk).unwrap().as_slice());
    }

    fn run_mlkem768(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem768);

        // currently, the wycheproof tests contain only valid tests, so just run them; no errors to check

        let seed =
            KeyMaterial512::from_bytes_as_type(&hex::decode(&self.seed).unwrap(), KeyType::Seed)
                .unwrap();

        let (ek, dk) = MLKEM768PrivateKey::from_seed(&seed).unwrap();

        assert_eq!(ek, MLKEM768PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()).unwrap());
        assert_eq!(&ek.encode(), hex::decode(&self.ek).unwrap().as_slice());

        assert_eq!(dk, MLKEM768PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap()).unwrap());
        assert_eq!(&dk.encode(), hex::decode(&self.dk).unwrap().as_slice());
    }

    fn run_mlkem1024(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem1024);

        // currently, the wycheproof tests contain only valid tests, so just run them; no errors to check

        let seed =
            KeyMaterial512::from_bytes_as_type(&hex::decode(&self.seed).unwrap(), KeyType::Seed)
                .unwrap();

        let (ek, dk) = MLKEM1024PrivateKey::from_seed(&seed).unwrap();

        assert_eq!(ek, MLKEM1024PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()).unwrap());
        assert_eq!(&ek.encode(), hex::decode(&self.ek).unwrap().as_slice());

        assert_eq!(dk, MLKEM1024PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap()).unwrap());
        assert_eq!(&dk.encode(), hex::decode(&self.dk).unwrap().as_slice());
    }
}

#[derive(Clone)]
struct MLKEMSemiExpandedDecapsTestCase {
    parameter_set: ParameterSet,
    tc_id: u32,
    comment: String,
    dk: String,
    c: String,
    result: String,
}

impl MLKEMSemiExpandedDecapsTestCase {
    fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            tc_id: 0,
            comment: String::new(),
            dk: String::new(),
            c: String::new(),
            result: String::new(),
        }
    }

    fn parse(json: Value, parameter_set: ParameterSet) -> Vec<Self> {
        let mut test_cases = Vec::<Self>::new();

        let groups = json["testGroups"].as_array().expect("testGroups is not an array");
        for group in groups {
            let tests = group["tests"].as_array().expect("tests is not an array");
            for test in tests {
                test_cases.push(Self {
                    parameter_set: parameter_set.clone(),
                    tc_id: test["tcId"].as_u64().expect("tcId missing") as u32,
                    comment: test["comment"].as_str().unwrap_or("").to_string(),
                    dk: test["dk"].as_str().unwrap_or("").to_string(),
                    c: test["c"].as_str().unwrap_or("").to_string(),
                    result: test["result"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        test_cases
    }

    fn run_mlkem512(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem512);

        /* Load the private key */
        let _dk = match MLKEM512PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap()) {
            Ok(dk) => dk,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to load private key: {:?}", e);
                }
            }
        };

        // these tests provide c, but not the output key k,
        // so there's really no reason to perform the decaps since there's really nothing to check it against
    }

    fn run_mlkem768(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem768);

        /* Load the private key */
        let _dk = match MLKEM768PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap()) {
            Ok(dk) => dk,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to load private key: {:?}", e);
                }
            }
        };

        // these tests provide c, but not the output key k,
        // so there's really no reason to perform the decaps since there's really nothing to check it against
    }

    fn run_mlkem1024(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem1024);

        /* Load the private key */
        let _dk = match MLKEM1024PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap()) {
            Ok(dk) => dk,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to load private key: {:?}", e);
                }
            }
        };

        // these tests provide c, but not the output key k,
        // so there's really no reason to perform the decaps since there's really nothing to check it against
    }
}

#[derive(Clone)]
struct MLKEMTestCase {
    parameter_set: ParameterSet,
    tc_id: u32,
    comment: String,
    seed: String,
    ek: String,
    c: String,
    k: String,
    result: String,
}

impl MLKEMTestCase {
    fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            tc_id: 0,
            comment: String::new(),
            seed: String::new(),
            ek: String::new(),
            c: String::new(),
            k: String::new(),
            result: String::new(),
        }
    }

    fn parse(json: Value, parameter_set: ParameterSet) -> Vec<Self> {
        let mut test_cases = Vec::<Self>::new();

        let groups = json["testGroups"].as_array().expect("testGroups is not an array");
        for group in groups {
            let tests = group["tests"].as_array().expect("tests is not an array");
            for test in tests {
                test_cases.push(Self {
                    parameter_set: parameter_set.clone(),
                    tc_id: test["tcId"].as_u64().expect("tcId missing") as u32,
                    comment: test["comment"].as_str().unwrap_or("").to_string(),
                    seed: test["seed"].as_str().unwrap_or("").to_string(),
                    ek: test["ek"].as_str().unwrap_or("").to_string(),
                    c: test["c"].as_str().unwrap_or("").to_string(),
                    k: test["K"].as_str().unwrap_or("").to_string(),
                    result: test["result"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        test_cases
    }

    fn run_mlkem512(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem512);

        /* Load the private key */
        let mut seed = match KeyMaterial512::from_bytes_as_type(
            &hex::decode(&self.seed).unwrap(),
            KeyType::Seed,
        ) {
            Ok(seed) => seed,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to load seed: {:?}", e);
                }
            }
        };
        // allow an all-zero seed for testing
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed).unwrap();
            match seed.set_security_strength(SecurityStrength::_256bit) {
                Ok(_) => Ok(()),
                Err(e) => {
                    if self.result == "invalid" {
                        /* good */
                        Ok(())
                    } else {
                        panic!("{:?}", e)
                    }
                }
            }
        })
        .unwrap();

        let (ek, dk) = match MLKEM512PrivateKey::from_seed(&seed) {
            Ok((ek, dk)) => (ek, dk),
            Err(e) => {
                if self.result == "invalid" {
                    return;
                } else {
                    panic!("Failed to generate key pair: {:?}", e);
                }
            }
        };

        // check that the derived ek matches the provided one
        assert_eq!(&ek.encode(), &hex::decode(&self.ek).unwrap().as_slice());

        // these tests don't provide m, so can't test deterministic encaps

        // test decaps
        // A ciphertext of the wrong length cannot reach `decaps`: the length is its type.
        let Ok(c) = <[u8; MLKEM512_CT_LEN]>::try_from(hex::decode(&self.c).unwrap()) else {
            assert_eq!(self.result, "invalid", "a ciphertext of the wrong length must be invalid");
            return;
        };
        let k = match dk.decaps(&c, ()) {
            Ok(k) => k,
            Err(e) => {
                if self.result == "invalid" {
                    return;
                } else {
                    panic!("Failed to decapsulate: {:?}", e);
                }
            }
        };

        assert_eq!(k.ref_to_bytes(), hex::decode(&self.k).unwrap().as_slice());
    }

    fn run_mlkem768(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem768);

        /* Load the private key */
        let mut seed = match KeyMaterial512::from_bytes_as_type(
            &hex::decode(&self.seed).unwrap(),
            KeyType::Seed,
        ) {
            Ok(seed) => seed,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to load seed: {:?}", e);
                }
            }
        };
        // allow an all-zero seed for testing
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed).unwrap();
            match seed.set_security_strength(SecurityStrength::_256bit) {
                Ok(_) => Ok(()),
                Err(e) => {
                    if self.result == "invalid" {
                        /* good */
                        Ok(())
                    } else {
                        panic!("{:?}", e)
                    }
                }
            }
        })
        .unwrap();

        let (ek, dk) = match MLKEM768PrivateKey::from_seed(&seed) {
            Ok((ek, dk)) => (ek, dk),
            Err(e) => {
                if self.result == "invalid" {
                    return;
                } else {
                    panic!("Failed to generate key pair: {:?}", e);
                }
            }
        };

        // check that the derived ek matches the provided one
        assert_eq!(&ek.encode(), &hex::decode(&self.ek).unwrap().as_slice());

        // these tests don't provide m, so can't test deterministic encaps

        // test decaps
        // A ciphertext of the wrong length cannot reach `decaps`: the length is its type.
        let Ok(c) = <[u8; MLKEM768_CT_LEN]>::try_from(hex::decode(&self.c).unwrap()) else {
            assert_eq!(self.result, "invalid", "a ciphertext of the wrong length must be invalid");
            return;
        };
        let k = match dk.decaps(&c, ()) {
            Ok(k) => k,
            Err(e) => {
                if self.result == "invalid" {
                    return;
                } else {
                    panic!("Failed to decapsulate: {:?}", e);
                }
            }
        };

        assert_eq!(k.ref_to_bytes(), hex::decode(&self.k).unwrap().as_slice());
    }

    fn run_mlkem1024(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mlkem1024);

        /* Load the private key */
        let mut seed = match KeyMaterial512::from_bytes_as_type(
            &hex::decode(&self.seed).unwrap(),
            KeyType::Seed,
        ) {
            Ok(seed) => seed,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to load seed: {:?}", e);
                }
            }
        };
        // allow an all-zero seed for testing
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed).unwrap();
            match seed.set_security_strength(SecurityStrength::_256bit) {
                Ok(_) => Ok(()),
                Err(e) => {
                    if self.result == "invalid" {
                        /* good */
                        Ok(())
                    } else {
                        panic!("{:?}", e)
                    }
                }
            }
        })
        .unwrap();

        let (ek, dk) = match MLKEM1024PrivateKey::from_seed(&seed) {
            Ok((ek, dk)) => (ek, dk),
            Err(e) => {
                if self.result == "invalid" {
                    return;
                } else {
                    panic!("Failed to generate key pair: {:?}", e);
                }
            }
        };

        // check that the derived ek matches the provided one
        assert_eq!(&ek.encode(), &hex::decode(&self.ek).unwrap().as_slice());

        // these tests don't provide m, so can't test deterministic encaps

        // test decaps
        // A ciphertext of the wrong length cannot reach `decaps`: the length is its type.
        let Ok(c) = <[u8; MLKEM1024_CT_LEN]>::try_from(hex::decode(&self.c).unwrap()) else {
            assert_eq!(self.result, "invalid", "a ciphertext of the wrong length must be invalid");
            return;
        };
        let k = match dk.decaps(&c, ()) {
            Ok(k) => k,
            Err(e) => {
                if self.result == "invalid" {
                    return;
                } else {
                    panic!("Failed to decapsulate: {:?}", e);
                }
            }
        };

        assert_eq!(k.ref_to_bytes(), hex::decode(&self.k).unwrap().as_slice());
    }
}
