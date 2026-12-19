//! Known-answer tests for ML-KEM-512/768/1024 against `ML-KEM-keyGen.txt` and
//! `ML-KEM-encapDecap.txt`.
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), found as
//! the test framework's `test_data_loaders` describes, under `pqc/crypto/mlkem/`. If it is not
//! present the tests fail.

use bouncycastle_core::traits::KeyPairFromSeed;

use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hex;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterial512, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::mlkem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::mlkem::{
    MLKEM512_CT_LEN, MLKEM512_PK_LEN, MLKEM512_SK_LEN, MLKEM512PrivateKey, MLKEM512PublicKey,
    MLKEM768_CT_LEN, MLKEM768_PK_LEN, MLKEM768_SK_LEN, MLKEM768PrivateKey, MLKEM768PublicKey,
    MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN, MLKEM1024PrivateKey, MLKEM1024PublicKey,
};

const TEST_DATA_DIR: &str = "pqc/crypto/mlkem";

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
#[allow(non_snake_case)]
fn ML_KEM_keyGen() {
    let contents = bc_test_data(TEST_DATA_DIR, "ML-KEM-keyGen.txt");

    let test_cases = KeyGenTestCase::parse(contents);
    assert_eq!(test_cases.len(), 75, "ML-KEM-keyGen.txt: expected 75 cases");

    for test_case in test_cases {
        test_case.run();
    }
}

#[derive(Clone)]
struct KeyGenTestCase {
    vs_id: u32,
    algorithm: String,
    mode: String,
    revision: String,
    is_sample: bool,
    tg_id: u32,
    test_type: String,
    parameter_set: String,
    tc_id: u32,
    z: String,
    d: String,
    ek: String,
    dk: String,
}

impl KeyGenTestCase {
    fn new() -> Self {
        Self {
            vs_id: 0,
            algorithm: String::new(),
            mode: String::new(),
            revision: String::new(),
            is_sample: false,
            tg_id: 0,
            test_type: String::new(),
            parameter_set: String::new(),
            tc_id: 0,
            z: String::new(),
            d: String::new(),
            ek: String::new(),
            dk: String::new(),
        }
    }

    fn is_full(&self) -> bool {
        !self.algorithm.is_empty()
    }

    fn parse(data: String) -> Vec<KeyGenTestCase> {
        let mut test_cases = Vec::<KeyGenTestCase>::new();
        let mut test_case = KeyGenTestCase::new();
        // Whether `test_case` holds a record not yet pushed: a file need not end with a blank
        // line.
        let mut pending = false;
        for line in data.lines() {
            let (tag, value) = match line.split_once(" = ") {
                Some(pair) => pair,
                None => {
                    if pending && test_case.is_full() {
                        test_cases.push(test_case.clone());
                    }
                    pending = false;
                    continue;
                }
            };
            pending = true;

            match tag {
                "vsId" => test_case.vs_id = value.parse().unwrap(),
                "algorithm" => test_case.algorithm = value.to_string(),
                "mode" => test_case.mode = value.to_string(),
                "revision" => test_case.revision = value.to_string(),
                "isSample" => test_case.is_sample = value.parse().unwrap(),
                "tgId" => test_case.tg_id = value.parse().unwrap(),
                "testType" => test_case.test_type = value.to_string(),
                "parameterSet" => test_case.parameter_set = value.to_string(),
                "tcId" => test_case.tc_id = value.parse().unwrap(),
                "z" => test_case.z = value.to_string(),
                "d" => test_case.d = value.to_string(),
                "ek" => test_case.ek = value.to_string(),
                "dk" => test_case.dk = value.to_string(),
                val => panic!("Invalid tag: {}", val),
            }
        }

        if pending && test_case.is_full() {
            test_cases.push(test_case);
        }

        test_cases
    }

    fn run(&self) {
        assert_eq!(self.mode, "keyGen");

        let mut seed_bytes = [0u8; 64];
        seed_bytes[..32].copy_from_slice(&hex::decode(&self.d).unwrap());
        seed_bytes[32..].copy_from_slice(&hex::decode(&self.z).unwrap());

        let mut seed = KeyMaterial512::from_bytes_as_type(&seed_bytes, KeyType::Seed).unwrap();

        // for the purposes of the test cases, accept an all-zero seed
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed)?;
            seed.set_security_strength(SecurityStrength::_256bit)
        })
        .unwrap();

        match self.parameter_set.as_str() {
            "ML-KEM-512" => {
                let (pk, sk) = MLKEM512PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLKEM512_PK_LEN] =
                    hex::decode(&self.ek).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLKEM512_SK_LEN] =
                    hex::decode(&self.dk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);
            }
            "ML-KEM-768" => {
                let (pk, sk) = MLKEM768PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLKEM768_PK_LEN] =
                    hex::decode(&self.ek).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLKEM768_SK_LEN] =
                    hex::decode(&self.dk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);
            }
            "ML-KEM-1024" => {
                let (pk, sk) = MLKEM1024PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLKEM1024_PK_LEN] =
                    hex::decode(&self.ek).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLKEM1024_SK_LEN] =
                    hex::decode(&self.dk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);
            }
            val => panic!("Invalid parameter set: {}", val),
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn ML_KEM_encapDecap() {
    let contents = bc_test_data(TEST_DATA_DIR, "ML-KEM-encapDecap.txt");

    let test_cases = EncapDecapTestCase::parse(contents);
    assert_eq!(test_cases.len(), 105, "ML-KEM-encapDecap.txt: expected 105 cases");

    let num_tests = test_cases.len();
    for test_case in test_cases {
        test_case.run();
    }

    println!("SUCCESS! ML-KEM-encapDecap test cases passed: {}!", num_tests);
}

#[derive(Clone)]
struct EncapDecapTestCase {
    vs_id: u32,
    algorithm: String,
    mode: String,
    revision: String,
    is_sample: bool,
    tg_id: u32,
    test_type: String,
    parameter_set: String,
    function: String,
    tc_id: u32,
    ek: String,
    dk: String,
    m: String,
    c: String,
    k: String,
}

impl EncapDecapTestCase {
    fn new() -> Self {
        Self {
            vs_id: 0,
            algorithm: String::new(),
            mode: String::new(),
            revision: String::new(),
            is_sample: false,
            tg_id: 0,
            test_type: String::new(),
            parameter_set: String::new(),
            function: String::new(),
            tc_id: 0,
            ek: String::new(),
            dk: String::new(),
            m: String::new(),
            c: String::new(),
            k: String::new(),
        }
    }

    fn is_full(&self) -> bool {
        !self.algorithm.is_empty()
    }

    fn parse(data: String) -> Vec<EncapDecapTestCase> {
        let mut test_cases = Vec::<EncapDecapTestCase>::new();
        let mut test_case = EncapDecapTestCase::new();
        // Whether `test_case` holds a record not yet pushed: a file need not end with a blank
        // line.
        let mut pending = false;
        for line in data.lines() {
            let (tag, value) = match line.split_once(" = ") {
                Some(pair) => pair,
                None => {
                    if pending && test_case.is_full() {
                        test_cases.push(test_case.clone());
                    }
                    pending = false;
                    continue;
                }
            };
            pending = true;

            match tag {
                "vsId" => test_case.vs_id = value.parse().unwrap(),
                "algorithm" => test_case.algorithm = value.to_string(),
                "mode" => test_case.mode = value.to_string(),
                "revision" => test_case.revision = value.to_string(),
                "isSample" => test_case.is_sample = value.parse().unwrap(),
                "tgId" => test_case.tg_id = value.parse().unwrap(),
                "testType" => test_case.test_type = value.to_string(),
                "parameterSet" => test_case.parameter_set = value.to_string(),
                "function" => test_case.function = value.to_string(),
                "tcId" => test_case.tc_id = value.parse().unwrap(),
                "ek" => test_case.ek = value.to_string(),
                "dk" => test_case.dk = value.to_string(),
                "m" => test_case.m = value.to_string(),
                "c" => test_case.c = value.to_string(),
                "k" => test_case.k = value.to_string(),
                val => panic!("Invalid tag: {}", val),
            }
        }

        if pending && test_case.is_full() {
            test_cases.push(test_case);
        }

        test_cases
    }

    fn run(&self) {
        assert_eq!(self.mode, "encapDecap");

        match self.parameter_set.as_str() {
            "ML-KEM-512" => {
                match self.function.as_str() {
                    "encapsulation" => {
                        let pk =
                            MLKEM512PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()).unwrap();
                        let m: [u8; 32] = hex::decode(&self.m).unwrap().try_into().unwrap();
                        let (ct, ss) = pk.encaps_with_randomness(&randomness(m)).unwrap();

                        let expected_ss = hex::decode(&self.k).unwrap();
                        let expected_ct = hex::decode(&self.c).unwrap();

                        assert_eq!(ss.ref_to_bytes(), expected_ss.as_slice());
                        assert_eq!(ct, expected_ct.as_slice());
                    }
                    "decapsulation" => {
                        let sk = MLKEM512PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap())
                            .unwrap();
                        let ct: [u8; MLKEM512_CT_LEN] =
                            hex::decode(&self.c).unwrap().try_into().unwrap();
                        let ss = sk.decaps(&ct, ()).unwrap();

                        let expected_ss = hex::decode(&self.k).unwrap();
                        assert_eq!(ss.ref_to_bytes(), expected_ss.as_slice());
                    }
                    _ => panic!("Invalid function: {}", self.function),
                };
            }
            "ML-KEM-768" => {
                match self.function.as_str() {
                    "encapsulation" => {
                        let pk =
                            MLKEM768PublicKey::from_bytes(&hex::decode(&self.ek).unwrap()).unwrap();
                        let m: [u8; 32] = hex::decode(&self.m).unwrap().try_into().unwrap();
                        let (ct, ss) = pk.encaps_with_randomness(&randomness(m)).unwrap();

                        let expected_ss = hex::decode(&self.k).unwrap();
                        let expected_ct = hex::decode(&self.c).unwrap();

                        assert_eq!(ss.ref_to_bytes(), expected_ss.as_slice());
                        assert_eq!(ct, expected_ct.as_slice());
                    }
                    "decapsulation" => {
                        let sk = MLKEM768PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap())
                            .unwrap();
                        let ct: [u8; MLKEM768_CT_LEN] =
                            hex::decode(&self.c).unwrap().try_into().unwrap();
                        let ss = sk.decaps(&ct, ()).unwrap();

                        let expected_ss = hex::decode(&self.k).unwrap();
                        assert_eq!(ss.ref_to_bytes(), expected_ss.as_slice());
                    }
                    _ => panic!("Invalid function: {}", self.function),
                };
            }
            "ML-KEM-1024" => {
                match self.function.as_str() {
                    "encapsulation" => {
                        let pk = MLKEM1024PublicKey::from_bytes(&hex::decode(&self.ek).unwrap())
                            .unwrap();
                        let m: [u8; 32] = hex::decode(&self.m).unwrap().try_into().unwrap();
                        let (ct, ss) = pk.encaps_with_randomness(&randomness(m)).unwrap();

                        let expected_ss = hex::decode(&self.k).unwrap();
                        let expected_ct = hex::decode(&self.c).unwrap();

                        assert_eq!(ss.ref_to_bytes(), expected_ss.as_slice());
                        assert_eq!(ct, expected_ct.as_slice());
                    }
                    "decapsulation" => {
                        let sk = MLKEM1024PrivateKey::from_bytes(&hex::decode(&self.dk).unwrap())
                            .unwrap();
                        let ct: [u8; MLKEM1024_CT_LEN] =
                            hex::decode(&self.c).unwrap().try_into().unwrap();
                        let ss = sk.decaps(&ct, ()).unwrap();

                        let expected_ss = hex::decode(&self.k).unwrap();
                        assert_eq!(ss.ref_to_bytes(), expected_ss.as_slice());
                    }
                    _ => panic!("Invalid function: {}", self.function),
                };
            }
            val => panic!("Invalid parameter set: {}", val),
        }
    }
}
