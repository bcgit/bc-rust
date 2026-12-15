//! Test against the project wycheproof repo available at:
//!     https://github.com/C2SP/wycheproof
//! Requires the wycheproof repository, found as the test framework's `test_data_loaders` describes.
//!
//! This test file exercises the following test sets:
//!
//!  * mldsa_44_sign_noseed_test
//!  * mldsa_44_sign_seed_test
//!  * mldsa_44_verify_test
//!  * mldsa_65_sign_noseed_test
//!  * mldsa_65_sign_seed_test
//!  * mldsa_65_verify_test
//!  * mldsa_87_sign_noseed_test
//!  * mldsa_87_sign_seed_test
//!  * mldsa_87_verify_test

#![allow(dead_code)]

use bouncycastle_core::traits::KeyPairFromSeed;

use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::{
    Value, wycheproof_json, wycheproof_number_of_tests,
};
use bouncycastle_pqc::mldsa::{
    MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA65PrivateKey, MLDSA65PublicKey, MLDSA87PrivateKey,
    MLDSA87PublicKey, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait,
};

#[test]
fn mldsa_44_sign_noseed_test() {
    let json = wycheproof_json("mldsa_44_sign_noseed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_44_sign_noseed_test.json");
    let test_cases = MLDSASignNoSeedTestCase::parse(json, ParameterSet::Mldsa44);
    assert_eq!(test_cases.len(), expected, "mldsa_44_sign_noseed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa44();
    }

    println!("mldsa_44_sign_noseed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_44_sign_seed_test() {
    let json = wycheproof_json("mldsa_44_sign_seed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_44_sign_seed_test.json");
    let test_cases = MLDSASignSeedTestCase::parse(json, ParameterSet::Mldsa44);
    assert_eq!(test_cases.len(), expected, "mldsa_44_sign_seed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa44();
    }

    println!("mldsa_44_sign_seed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_44_verify_test() {
    let json = wycheproof_json("mldsa_44_verify_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_44_verify_test.json");
    let test_cases = MLDSAVerifyTestCase::parse(json, ParameterSet::Mldsa44);
    assert_eq!(test_cases.len(), expected, "mldsa_44_verify_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa44();
    }

    println!("mldsa_44_verify_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_65_sign_noseed_test() {
    let json = wycheproof_json("mldsa_65_sign_noseed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_65_sign_noseed_test.json");
    let test_cases = MLDSASignNoSeedTestCase::parse(json, ParameterSet::Mldsa65);
    assert_eq!(test_cases.len(), expected, "mldsa_65_sign_noseed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa65();
    }

    println!("mldsa_65_sign_noseed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_65_sign_seed_test() {
    let json = wycheproof_json("mldsa_65_sign_seed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_65_sign_seed_test.json");
    let test_cases = MLDSASignSeedTestCase::parse(json, ParameterSet::Mldsa65);
    assert_eq!(test_cases.len(), expected, "mldsa_65_sign_seed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa65();
    }

    println!("mldsa_65_sign_seed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_65_verify_test() {
    let json = wycheproof_json("mldsa_65_verify_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_65_verify_test.json");
    let test_cases = MLDSAVerifyTestCase::parse(json, ParameterSet::Mldsa65);
    assert_eq!(test_cases.len(), expected, "mldsa_65_verify_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa65();
    }

    println!("mldsa_65_verify_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_87_sign_noseed_test() {
    let json = wycheproof_json("mldsa_87_sign_noseed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_87_sign_noseed_test.json");
    let test_cases = MLDSASignNoSeedTestCase::parse(json, ParameterSet::Mldsa87);
    assert_eq!(test_cases.len(), expected, "mldsa_87_sign_noseed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa87();
    }

    println!("mldsa_87_sign_noseed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_87_sign_seed_test() {
    let json = wycheproof_json("mldsa_87_sign_seed_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_87_sign_seed_test.json");
    let test_cases = MLDSASignSeedTestCase::parse(json, ParameterSet::Mldsa87);
    assert_eq!(test_cases.len(), expected, "mldsa_87_sign_seed_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa87();
    }

    println!("mldsa_87_sign_seed_test: all {} test cases passed.", num_test_cases);
}

#[test]
fn mldsa_87_verify_test() {
    let json = wycheproof_json("mldsa_87_verify_test.json");
    let expected = wycheproof_number_of_tests(&json, "mldsa_87_verify_test.json");
    let test_cases = MLDSAVerifyTestCase::parse(json, ParameterSet::Mldsa87);
    assert_eq!(test_cases.len(), expected, "mldsa_87_verify_test.json: numberOfTests");

    let num_test_cases = test_cases.len();
    for test_case in test_cases {
        test_case.run_mldsa87();
    }

    println!("mldsa_87_verify_test: all {} test cases passed.", num_test_cases);
}

/* Structs for holding test data */

#[derive(Clone, Debug, PartialEq)]
enum ParameterSet {
    Mldsa44,
    Mldsa65,
    Mldsa87,
}

#[derive(Clone)]
struct MLDSASignNoSeedTestCase {
    parameter_set: ParameterSet,
    // testGroup-level fields, copied onto every test case in the group
    private_key: String,
    public_key: String,
    // test-level `rnd`: present only on hedged/randomized cases; absent = deterministic (all-zero).
    rnd: Option<String>,
    // test-level fields
    tc_id: u32,
    comment: String,
    msg: Option<String>,
    mu: String,
    ctx: Option<String>,
    sig: String,
    result: String,
}

impl MLDSASignNoSeedTestCase {
    fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            private_key: String::new(),
            public_key: String::new(),
            rnd: None,
            tc_id: 0,
            comment: String::new(),
            msg: None,
            mu: String::new(),
            ctx: None,
            sig: String::new(),
            result: String::new(),
        }
    }

    fn parse(json: Value, parameter_set: ParameterSet) -> Vec<Self> {
        let mut test_cases = Vec::<Self>::new();

        let groups = json["testGroups"].as_array().expect("testGroups is not an array");
        for group in groups {
            // The private/public key are defined once per group and shared by
            // every test in that group.
            let private_key = group["privateKey"].as_str().unwrap_or("").to_string();
            let public_key = group["publicKey"].as_str().unwrap_or("").to_string();

            let tests = group["tests"].as_array().expect("tests is not an array");
            for test in tests {
                test_cases.push(Self {
                    parameter_set: parameter_set.clone(),
                    private_key: private_key.clone(),
                    public_key: public_key.clone(),
                    rnd: test["rnd"].as_str().map(|s| s.to_string()),
                    tc_id: test["tcId"].as_u64().expect("tcId missing") as u32,
                    comment: test["comment"].as_str().unwrap_or("").to_string(),
                    msg: test["msg"].as_str().map(|msg| msg.to_string()),
                    mu: test["mu"].as_str().unwrap_or("").to_string(),
                    ctx: test["ctx"].as_str().map(|s| s.to_string()),
                    sig: test["sig"].as_str().unwrap_or("").to_string(),
                    result: test["result"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        test_cases
    }

    fn run_mldsa44(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa44);

        /* Load the keys */

        let sk = match MLDSA44PrivateKey::from_bytes(&hex::decode(&self.private_key).unwrap()) {
            Ok(sk) => sk,
            Err(KeyDecodingError(_)) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to decode private key: {}", self.comment);
                }
            }
        };

        let pk = MLDSA44PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()).unwrap();

        /* Compute the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        // build mu
        let mu: [u8; 64] = if self.msg.is_none() {
            // it can't be computed, so just takes the one provided
            hex::decode(&self.mu).unwrap().as_slice().try_into().unwrap()
        } else {
            match pk.compute_mu(
                &hex::decode(self.msg.clone().unwrap()).unwrap(),
                ctx_vec.as_deref().unwrap_or(&[]),
            ) {
                Ok(mu) => mu,
                Err(SignatureError::LengthError(_)) => {
                    if self.result == "invalid" {
                        /* good -- test passed */
                        return;
                    } else {
                        panic!("failed to compute mu")
                    }
                }
                _ => panic!("failed to compute mu"),
            }
        };
        assert_eq!(mu, hex::decode(&self.mu).unwrap().as_slice());

        // generate the signature using an all-zero signing nonce
        // Use the vector's `rnd` when present (hedged/randomized cases); deterministic vectors omit
        // it and are signed with the all-zero nonce.
        let sig = match &self.rnd {
            Some(rnd) => {
                sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(rnd).unwrap())).unwrap()
            }
            None => sk.sign_mu_deterministic(&mu).unwrap(),
        };
        assert_eq!(sig, hex::decode(&self.sig).unwrap().as_slice());

        let res = pk.verify_mu(&mu, &hex::decode(&self.sig).unwrap().try_into().unwrap());

        if self.result == "valid" {
            res.unwrap()
        } else {
            assert!(res.is_err());
        };
    }

    fn run_mldsa65(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa65);

        /* Load the keys */

        let sk = match MLDSA65PrivateKey::from_bytes(&hex::decode(&self.private_key).unwrap()) {
            Ok(sk) => sk,
            Err(KeyDecodingError(_)) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to decode private key: {}", self.comment);
                }
            }
        };

        let pk = MLDSA65PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()).unwrap();

        /* Compute the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        // build mu
        let mu: [u8; 64] = if self.msg.is_none() {
            // it can't be computed, so just takes the one provided
            hex::decode(&self.mu).unwrap().as_slice().try_into().unwrap()
        } else {
            match pk.compute_mu(
                &hex::decode(self.msg.clone().unwrap()).unwrap(),
                ctx_vec.as_deref().unwrap_or(&[]),
            ) {
                Ok(mu) => mu,
                Err(SignatureError::LengthError(_)) => {
                    if self.result == "invalid" {
                        /* good -- test passed */
                        return;
                    } else {
                        panic!("failed to compute mu")
                    }
                }
                _ => panic!("failed to compute mu"),
            }
        };
        assert_eq!(mu, hex::decode(&self.mu).unwrap().as_slice());

        // generate the signature using an all-zero signing nonce
        // Use the vector's `rnd` when present (hedged/randomized cases); deterministic vectors omit
        // it and are signed with the all-zero nonce.
        let sig = match &self.rnd {
            Some(rnd) => {
                sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(rnd).unwrap())).unwrap()
            }
            None => sk.sign_mu_deterministic(&mu).unwrap(),
        };
        assert_eq!(sig, hex::decode(&self.sig).unwrap().as_slice());

        let res = pk.verify_mu(&mu, &hex::decode(&self.sig).unwrap().try_into().unwrap());

        if self.result == "valid" {
            res.unwrap()
        } else {
            assert!(res.is_err());
        };
    }

    fn run_mldsa87(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa87);

        /* Load the keys */

        let sk = match MLDSA87PrivateKey::from_bytes(&hex::decode(&self.private_key).unwrap()) {
            Ok(sk) => sk,
            Err(KeyDecodingError(_)) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("Failed to decode private key: {}", self.comment);
                }
            }
        };

        let pk = MLDSA87PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()).unwrap();

        /* Compute the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        // build mu
        let mu: [u8; 64] = if self.msg.is_none() {
            // it can't be computed, so just takes the one provided
            hex::decode(&self.mu).unwrap().as_slice().try_into().unwrap()
        } else {
            match pk.compute_mu(
                &hex::decode(self.msg.clone().unwrap()).unwrap(),
                ctx_vec.as_deref().unwrap_or(&[]),
            ) {
                Ok(mu) => mu,
                Err(SignatureError::LengthError(_)) => {
                    if self.result == "invalid" {
                        /* good -- test passed */
                        return;
                    } else {
                        panic!("failed to compute mu")
                    }
                }
                _ => panic!("failed to compute mu"),
            }
        };
        assert_eq!(mu, hex::decode(&self.mu).unwrap().as_slice());

        // generate the signature using an all-zero signing nonce
        // Use the vector's `rnd` when present (hedged/randomized cases); deterministic vectors omit
        // it and are signed with the all-zero nonce.
        let sig = match &self.rnd {
            Some(rnd) => {
                sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(rnd).unwrap())).unwrap()
            }
            None => sk.sign_mu_deterministic(&mu).unwrap(),
        };
        assert_eq!(sig, hex::decode(&self.sig).unwrap().as_slice());

        let res = pk.verify_mu(&mu, &hex::decode(&self.sig).unwrap().try_into().unwrap());

        if self.result == "valid" {
            res.unwrap();
        } else {
            assert!(res.is_err());
        };
    }
}

#[derive(Clone)]
struct MLDSASignSeedTestCase {
    parameter_set: ParameterSet,
    // testGroup-level fields, copied onto every test case in the group
    private_seed: String,
    public_key: String,
    // test-level `rnd`: present only on hedged/randomized cases; absent = deterministic (all-zero).
    rnd: Option<String>,
    // test-level fields
    tc_id: u32,
    comment: String,
    msg: Option<String>,
    mu: String,
    ctx: Option<String>,
    sig: String,
    result: String,
}

impl MLDSASignSeedTestCase {
    fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            private_seed: String::new(),
            public_key: String::new(),
            rnd: None,
            tc_id: 0,
            comment: String::new(),
            msg: None,
            mu: String::new(),
            ctx: None,
            sig: String::new(),
            result: String::new(),
        }
    }

    fn parse(json: Value, parameter_set: ParameterSet) -> Vec<Self> {
        let mut test_cases = Vec::<Self>::new();

        let groups = json["testGroups"].as_array().expect("testGroups is not an array");
        for group in groups {
            // The private/public key are defined once per group and shared by
            // every test in that group.
            let private_seed = group["privateSeed"].as_str().unwrap_or("").to_string();
            let public_key = group["publicKey"].as_str().unwrap_or("").to_string();

            let tests = group["tests"].as_array().expect("tests is not an array");
            for test in tests {
                test_cases.push(Self {
                    parameter_set: parameter_set.clone(),
                    private_seed: private_seed.clone(),
                    public_key: public_key.clone(),
                    rnd: test["rnd"].as_str().map(|s| s.to_string()),
                    tc_id: test["tcId"].as_u64().expect("tcId missing") as u32,
                    comment: test["comment"].as_str().unwrap_or("").to_string(),
                    msg: test["msg"].as_str().map(|msg| msg.to_string()),
                    mu: test["mu"].as_str().unwrap_or("").to_string(),
                    ctx: test["ctx"].as_str().map(|s| s.to_string()),
                    sig: test["sig"].as_str().unwrap_or("").to_string(),
                    result: test["result"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        test_cases
    }

    fn run_mldsa44(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa44);

        /* Load the keys */

        let mut seed = match KeyMaterial256::from_bytes_as_type(
            &hex::decode(&self.private_seed).unwrap(),
            KeyType::Seed,
        ) {
            Ok(seed) => seed,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        };
        // allow an all-zero seed for testing
        do_hazardous_operations(&mut seed, |seed| seed.set_key_type(KeyType::Seed)).unwrap();
        match do_hazardous_operations(&mut seed, |seed| {
            seed.set_security_strength(SecurityStrength::_256bit)
        }) {
            Ok(_) => (),
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        }

        let (pk, sk) = match MLDSA44PrivateKey::from_seed(&seed) {
            Ok((pk, sk)) => (pk, sk),
            Err(e) => {
                panic!("{:?}", e)
            }
        };

        let loaded_pk =
            MLDSA44PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()).unwrap();
        assert_eq!(loaded_pk, pk);

        /* Compute the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        // build mu
        let mu: [u8; 64] = if self.msg.is_none() {
            // it can't be computed, so just takes the one provided
            hex::decode(&self.mu).unwrap().as_slice().try_into().unwrap()
        } else {
            match pk.compute_mu(
                &hex::decode(self.msg.clone().unwrap()).unwrap(),
                ctx_vec.as_deref().unwrap_or(&[]),
            ) {
                Ok(mu) => mu,
                Err(SignatureError::LengthError(_)) => {
                    if self.result == "invalid" {
                        /* good -- test passed */
                        return;
                    } else {
                        panic!("failed to compute mu")
                    }
                }
                _ => panic!("failed to compute mu"),
            }
        };
        assert_eq!(mu, hex::decode(&self.mu).unwrap().as_slice());

        // generate the signature using an all-zero signing nonce
        // Use the vector's `rnd` when present (hedged/randomized cases); deterministic vectors omit
        // it and are signed with the all-zero nonce.
        let sig = match &self.rnd {
            Some(rnd) => {
                sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(rnd).unwrap())).unwrap()
            }
            None => sk.sign_mu_deterministic(&mu).unwrap(),
        };
        assert_eq!(sig, hex::decode(&self.sig).unwrap().as_slice());

        let res = pk.verify_mu(&mu, &hex::decode(&self.sig).unwrap().try_into().unwrap());

        if self.result == "valid" {
            res.unwrap();
        } else {
            assert!(res.is_err());
        };
    }

    fn run_mldsa65(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa65);

        /* Load the keys */

        let mut seed = match KeyMaterial256::from_bytes_as_type(
            &hex::decode(&self.private_seed).unwrap(),
            KeyType::Seed,
        ) {
            Ok(seed) => seed,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        };
        // allow an all-zero seed for testing
        do_hazardous_operations(&mut seed, |seed| seed.set_key_type(KeyType::Seed)).unwrap();
        match do_hazardous_operations(&mut seed, |seed| {
            seed.set_security_strength(SecurityStrength::_256bit)
        }) {
            Ok(_) => (),
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        }

        let (pk, sk) = match MLDSA65PrivateKey::from_seed(&seed) {
            Ok((pk, sk)) => (pk, sk),
            Err(e) => {
                panic!("{:?}", e)
            }
        };

        let loaded_pk =
            MLDSA65PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()).unwrap();
        assert_eq!(loaded_pk, pk);

        /* Compute the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        // build mu
        let mu: [u8; 64] = if self.msg.is_none() {
            // it can't be computed, so just takes the one provided
            hex::decode(&self.mu).unwrap().as_slice().try_into().unwrap()
        } else {
            match pk.compute_mu(
                &hex::decode(self.msg.clone().unwrap()).unwrap(),
                ctx_vec.as_deref().unwrap_or(&[]),
            ) {
                Ok(mu) => mu,
                Err(SignatureError::LengthError(_)) => {
                    if self.result == "invalid" {
                        /* good -- test passed */
                        return;
                    } else {
                        panic!("failed to compute mu")
                    }
                }
                _ => panic!("failed to compute mu"),
            }
        };
        assert_eq!(mu, hex::decode(&self.mu).unwrap().as_slice());

        // generate the signature using an all-zero signing nonce
        // Use the vector's `rnd` when present (hedged/randomized cases); deterministic vectors omit
        // it and are signed with the all-zero nonce.
        let sig = match &self.rnd {
            Some(rnd) => {
                sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(rnd).unwrap())).unwrap()
            }
            None => sk.sign_mu_deterministic(&mu).unwrap(),
        };
        assert_eq!(sig, hex::decode(&self.sig).unwrap().as_slice());

        let res = pk.verify_mu(&mu, &hex::decode(&self.sig).unwrap().try_into().unwrap());

        if self.result == "valid" {
            res.unwrap();
        } else {
            assert!(res.is_err());
        };
    }

    fn run_mldsa87(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa87);

        /* Load the keys */

        let mut seed = match KeyMaterial256::from_bytes_as_type(
            &hex::decode(&self.private_seed).unwrap(),
            KeyType::Seed,
        ) {
            Ok(seed) => seed,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        };
        // allow an all-zero seed for testing
        do_hazardous_operations(&mut seed, |seed| seed.set_key_type(KeyType::Seed)).unwrap();
        match do_hazardous_operations(&mut seed, |seed| {
            seed.set_security_strength(SecurityStrength::_256bit)
        }) {
            Ok(_) => (),
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        }

        let (pk, sk) = match MLDSA87PrivateKey::from_seed(&seed) {
            Ok((pk, sk)) => (pk, sk),
            Err(e) => {
                panic!("{:?}", e)
            }
        };

        let loaded_pk =
            MLDSA87PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()).unwrap();
        assert_eq!(loaded_pk, pk);

        /* Compute the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        // build mu
        let mu: [u8; 64] = if self.msg.is_none() {
            // it can't be computed, so just takes the one provided
            hex::decode(&self.mu).unwrap().as_slice().try_into().unwrap()
        } else {
            match pk.compute_mu(
                &hex::decode(self.msg.clone().unwrap()).unwrap(),
                ctx_vec.as_deref().unwrap_or(&[]),
            ) {
                Ok(mu) => mu,
                Err(SignatureError::LengthError(_)) => {
                    if self.result == "invalid" {
                        /* good -- test passed */
                        return;
                    } else {
                        panic!("failed to compute mu")
                    }
                }
                _ => panic!("failed to compute mu"),
            }
        };
        assert_eq!(mu, hex::decode(&self.mu).unwrap().as_slice());

        // generate the signature using an all-zero signing nonce
        // Use the vector's `rnd` when present (hedged/randomized cases); deterministic vectors omit
        // it and are signed with the all-zero nonce.
        let sig = match &self.rnd {
            Some(rnd) => {
                sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(rnd).unwrap())).unwrap()
            }
            None => sk.sign_mu_deterministic(&mu).unwrap(),
        };
        assert_eq!(sig, hex::decode(&self.sig).unwrap().as_slice());

        let res = pk.verify_mu(&mu, &hex::decode(&self.sig).unwrap().try_into().unwrap());

        if self.result == "valid" {
            res.unwrap();
        } else {
            assert!(res.is_err());
        };
    }
}

#[derive(Clone)]
struct MLDSAVerifyTestCase {
    parameter_set: ParameterSet,
    // testGroup-level fields, copied onto every test case in the group
    public_key: String,
    // test-level fields
    tc_id: u32,
    comment: String,
    msg: String,
    ctx: Option<String>,
    sig: String,
    result: String,
}

impl MLDSAVerifyTestCase {
    fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            public_key: String::new(),
            tc_id: 0,
            comment: String::new(),
            msg: String::new(),
            ctx: None,
            sig: String::new(),
            result: String::new(),
        }
    }

    fn parse(json: Value, parameter_set: ParameterSet) -> Vec<Self> {
        let mut test_cases = Vec::<Self>::new();

        let groups = json["testGroups"].as_array().expect("testGroups is not an array");
        for group in groups {
            // The private/public key are defined once per group and shared by
            // every test in that group.
            let public_key = group["publicKey"].as_str().unwrap_or("").to_string();

            let tests = group["tests"].as_array().expect("tests is not an array");
            for test in tests {
                test_cases.push(Self {
                    parameter_set: parameter_set.clone(),
                    public_key: public_key.clone(),
                    tc_id: test["tcId"].as_u64().expect("tcId missing") as u32,
                    comment: test["comment"].as_str().unwrap_or("").to_string(),
                    msg: test["msg"].as_str().unwrap_or("").to_string(),
                    ctx: test["ctx"].as_str().map(|s| s.to_string()),
                    sig: test["sig"].as_str().unwrap_or("").to_string(),
                    result: test["result"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        test_cases
    }

    fn run_mldsa44(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa44);

        /* Load the key */

        let pk = match MLDSA44PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()) {
            Ok(pk) => pk,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        };

        /* Verify the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        match pk.verify(
            &hex::decode(&self.msg).unwrap(),
            ctx_vec.as_deref().unwrap_or(&[]),
            &hex::decode(&self.sig).unwrap(),
        ) {
            Ok(()) => {
                if self.result != "valid" {
                    panic!("signature passed when it should have failed:");
                }
            }
            Err(e) => {
                if self.result != "invalid" {
                    panic!("signature failed when it should have passed: {:?}", e);
                }
            }
        }
    }

    fn run_mldsa65(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa65);

        /* Load the key */

        let pk = match MLDSA65PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()) {
            Ok(pk) => pk,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        };

        /* Verify the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        match pk.verify(
            &hex::decode(&self.msg).unwrap(),
            ctx_vec.as_deref().unwrap_or(&[]),
            &hex::decode(&self.sig).unwrap(),
        ) {
            Ok(()) => {
                if self.result != "valid" {
                    panic!("signature passed when it should have failed:");
                }
            }
            Err(e) => {
                if self.result != "invalid" {
                    panic!("signature failed when it should have passed: {:?}", e);
                }
            }
        }
    }

    fn run_mldsa87(&self) {
        assert_eq!(self.parameter_set, ParameterSet::Mldsa87);

        /* Load the key */

        let pk = match MLDSA87PublicKey::from_bytes(&hex::decode(&self.public_key).unwrap()) {
            Ok(pk) => pk,
            Err(e) => {
                if self.result == "invalid" {
                    /* good */
                    return;
                } else {
                    panic!("{:?}", e)
                }
            }
        };

        /* Verify the signature */

        let ctx_vec = self.ctx.as_ref().map(|ctx| hex::decode(ctx).unwrap());

        match pk.verify(
            &hex::decode(&self.msg).unwrap(),
            ctx_vec.as_deref().unwrap_or(&[]),
            &hex::decode(&self.sig).unwrap(),
        ) {
            Ok(()) => {
                if self.result != "valid" {
                    panic!("signature passed when it should have failed");
                }
            }
            Err(e) => {
                if self.result != "invalid" {
                    panic!("signature failed when it should have passed: {:?}", e);
                }
            }
        }
    }
}
