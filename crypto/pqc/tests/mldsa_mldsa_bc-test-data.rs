//! Known-answer tests for ML-DSA-44/65/87 and HashML-DSA-44/65/87 against `ML-DSA-keyGen.txt`,
//! `ML-DSA-sigGen.txt`, `ML-DSA-sigVer.txt` and `mldsa{44,65,87}{,sha512}.rsp`.
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), found as
//! the test framework's `test_data_loaders` describes, under `pqc/crypto/mldsa/`. If it is not
//! present the tests fail.

#![allow(dead_code)]

use bouncycastle_core::traits::KeyPairFromSeed;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicPreHashSigningKey, OneShotVerifyingKey, PreHashVerifyingKey,
};
use bouncycastle_core::traits::{Hash, HashOneShot, PrivateKey, PublicKey, XOF, XOFSqueezer};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::mldsa::{
    MLDSA44_PK_LEN, MLDSA44_SK_LEN, MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA65_PK_LEN,
    MLDSA65_SK_LEN, MLDSA65PrivateKey, MLDSA65PublicKey, MLDSA87_PK_LEN, MLDSA87_SK_LEN,
    MLDSA87PrivateKey, MLDSA87PublicKey, MLDSAPrivateKeyTrait, MLDSAPublicKeyTrait, MuBuilder,
};

const TEST_DATA_DIR: &str = "pqc/crypto/mldsa";

#[test]
#[allow(non_snake_case)]
fn ML_DSA_keyGen() {
    let contents = bc_test_data(TEST_DATA_DIR, "ML-DSA-keyGen.txt");

    let test_cases = KeyGenTestCase::parse(contents);
    assert_eq!(test_cases.len(), 75, "ML-DSA-keyGen.txt: expected 75 cases");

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
    seed: String,
    pk: String,
    sk: String,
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
            seed: String::new(),
            pk: String::new(),
            sk: String::new(),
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
                "seed" => test_case.seed = value.to_string(),
                "pk" => test_case.pk = value.to_string(),
                "sk" => test_case.sk = value.to_string(),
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

        let mut seed =
            KeyMaterial256::from_bytes_as_type(&hex::decode(&self.seed).unwrap(), KeyType::Seed)
                .unwrap();
        // for the purposes of the test cases, accept an all-zero seed
        do_hazardous_operations(&mut seed, |seed| {
            seed.set_key_type(KeyType::Seed)?;
            seed.set_security_strength(SecurityStrength::_256bit)
        })
        .unwrap();

        match self.parameter_set.as_str() {
            "ML-DSA-44" => {
                let (pk, sk) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLDSA44_PK_LEN] =
                    hex::decode(&self.pk).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLDSA44_SK_LEN] =
                    hex::decode(&self.sk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);
            }
            "ML-DSA-65" => {
                let (pk, sk) = MLDSA65PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLDSA65_PK_LEN] =
                    hex::decode(&self.pk).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLDSA65_SK_LEN] =
                    hex::decode(&self.sk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);
            }
            "ML-DSA-87" => {
                let (pk, sk) = MLDSA87PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLDSA87_PK_LEN] =
                    hex::decode(&self.pk).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLDSA87_SK_LEN] =
                    hex::decode(&self.sk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);
            }
            val => panic!("Invalid parameter set: {}", val),
        }
    }
}

#[test]
#[allow(non_snake_case)]
fn ML_DSA_sigGen() {
    let contents = bc_test_data(TEST_DATA_DIR, "ML-DSA-sigGen.txt");

    let test_cases = SigGenTestCase::parse(contents);
    assert_eq!(test_cases.len(), 60, "ML-DSA-sigGen.txt: expected 60 cases");

    let num_tests = test_cases.len();
    for test_case in test_cases {
        test_case.run();
    }

    println!("SUCCESS! ML-DSA-sigGen test cases passed: {}!", num_tests);
}

#[derive(Clone)]
struct SigGenTestCase {
    vs_id: u32,
    algorithm: String,
    mode: String,
    revision: String,
    is_sample: bool,
    tg_id: u32,
    test_type: String,
    parameter_set: String,
    deterministic: bool,
    tc_id: u32,
    sk: String,
    message: String,
    rnd: String,
    signature: String,
}

impl SigGenTestCase {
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
            deterministic: false,
            tc_id: 0,
            sk: String::new(),
            message: String::new(),
            rnd: String::new(),
            signature: String::new(),
        }
    }

    fn is_full(&self) -> bool {
        !self.algorithm.is_empty()
    }

    fn parse(data: String) -> Vec<SigGenTestCase> {
        let mut test_cases = Vec::<SigGenTestCase>::new();
        let mut test_case = SigGenTestCase::new();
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
                "deterministic" => test_case.deterministic = value.parse().unwrap(),
                "tcId" => test_case.tc_id = value.parse().unwrap(),
                "sk" => test_case.sk = value.to_string(),
                "message" => test_case.message = value.to_string(),
                "rnd" => test_case.rnd = value.to_string(),
                "signature" => test_case.signature = value.to_string(),
                val => panic!("Invalid tag: {}", val),
            }
        }

        if pending && test_case.is_full() {
            test_cases.push(test_case);
        }

        test_cases
    }

    fn run(&self) {
        assert_eq!(self.mode, "sigGen");

        match self.parameter_set.as_str() {
            "ML-DSA-44" => {
                let sk = MLDSA44PrivateKey::from_bytes(&hex::decode(&self.sk).unwrap()).unwrap();

                // The vector is for the internal interface, so mu is built without the ctx framing.
                let mut mb = BustedMuBuilder::do_init(sk.tr()).unwrap();
                mb.do_update(&hex::decode(&self.message).unwrap());
                let mu = mb.do_final();

                let sig = if self.deterministic {
                    sk.sign_mu_deterministic(&mu).unwrap()
                } else {
                    sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(&self.rnd).unwrap()))
                        .unwrap()
                };
                assert_eq!(
                    &sig,
                    &*hex::decode(&self.signature).unwrap(),
                    "ML-DSA-sigGen params: {}, vsId: {}, tgId: {}, tcId: {}",
                    self.parameter_set,
                    self.vs_id,
                    self.tg_id,
                    self.tc_id
                );
            }
            "ML-DSA-65" => {
                let sk = MLDSA65PrivateKey::from_bytes(&hex::decode(&self.sk).unwrap()).unwrap();

                // The vector is for the internal interface, so mu is built without the ctx framing.
                let mut mb = BustedMuBuilder::do_init(sk.tr()).unwrap();
                mb.do_update(&hex::decode(&self.message).unwrap());
                let mu = mb.do_final();

                let sig = if self.deterministic {
                    sk.sign_mu_deterministic(&mu).unwrap()
                } else {
                    sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(&self.rnd).unwrap()))
                        .unwrap()
                };
                assert_eq!(&sig, &*hex::decode(&self.signature).unwrap());
            }
            "ML-DSA-87" => {
                let sk = MLDSA87PrivateKey::from_bytes(&hex::decode(&self.sk).unwrap()).unwrap();

                // The vector is for the internal interface, so mu is built without the ctx framing.
                let mut mb = BustedMuBuilder::do_init(sk.tr()).unwrap();
                mb.do_update(&hex::decode(&self.message).unwrap());
                let mu = mb.do_final();

                let sig = if self.deterministic {
                    sk.sign_mu_deterministic(&mu).unwrap()
                } else {
                    sk.sign_mu(&mu, &mut FixedSeedRNG::new(&hex::decode(&self.rnd).unwrap()))
                        .unwrap()
                };
                assert_eq!(&sig, &*hex::decode(&self.signature).unwrap());
            }
            val => panic!("Invalid parameter set: {}", val),
        }
    }
}

/// The sigVer vectors, like the sigGen ones, sign the message itself (ML-DSA's internal interface),
/// so each is checked against a mu built by `BustedMuBuilder` rather than through `verify`, which
/// would add the context prefix.
#[test]
#[allow(non_snake_case)]
fn ML_DSA_sigVer() {
    let contents = bc_test_data(TEST_DATA_DIR, "ML-DSA-sigVer.txt");

    let test_cases = SigVerTestCase::parse(contents);
    assert_eq!(test_cases.len(), 45, "ML-DSA-sigVer.txt: expected 45 cases");

    for test_case in test_cases {
        test_case.run();
    }
}

#[derive(Clone)]
struct SigVerTestCase {
    vs_id: u32,
    algorithm: String,
    mode: String,
    revision: String,
    is_sample: bool,
    tg_id: u32,
    test_type: String,
    parameter_set: String,
    pk: String,
    tc_id: u32,
    message: String,
    signature: String,
    test_passed: bool,
}

impl SigVerTestCase {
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
            pk: String::new(),
            message: String::new(),
            signature: String::new(),
            test_passed: false,
        }
    }

    fn is_full(&self) -> bool {
        !self.algorithm.is_empty()
    }

    fn parse(data: String) -> Vec<SigVerTestCase> {
        let mut test_cases = Vec::<SigVerTestCase>::new();
        let mut test_case = SigVerTestCase::new();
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
                "pk" => test_case.pk = value.to_string(),
                "tcId" => test_case.tc_id = value.parse().unwrap(),
                "message" => test_case.message = value.to_string(),
                "signature" => test_case.signature = value.to_string(),
                "testPassed" => test_case.test_passed = value.parse().unwrap(),
                val => panic!("Invalid tag: {}", val),
            }
        }

        if pending && test_case.is_full() {
            test_cases.push(test_case);
        }

        test_cases
    }

    fn run(&self) {
        assert_eq!(self.mode, "sigVer");

        match self.parameter_set.as_str() {
            "ML-DSA-44" => {
                let pk = MLDSA44PublicKey::from_bytes(&hex::decode(&self.pk).unwrap()).unwrap();

                let mu = BustedMuBuilder::compute_mu(
                    &hex::decode(&self.message).unwrap(),
                    &pk.compute_tr(),
                )
                .unwrap();
                let sig =
                    hex::decode(&self.signature).unwrap().try_into().expect("signature length");
                match pk.verify_mu(&mu, &sig) {
                    Ok(()) => {
                        if !self.test_passed {
                            panic!("Verification succeeded when it shouldn't have!")
                        }
                    }
                    Err(SignatureError::SignatureVerificationFailed) => {
                        if self.test_passed {
                            panic!(
                                "Verification failed when it shouldn't have! vsId: {}, tgId: {}, tcId: {}",
                                self.vs_id, self.tg_id, self.tc_id
                            )
                        }
                    }
                    _ => panic!("An unexpected error occurred"),
                }
            }
            "ML-DSA-65" => {
                let pk = MLDSA65PublicKey::from_bytes(&hex::decode(&self.pk).unwrap()).unwrap();

                let mu = BustedMuBuilder::compute_mu(
                    &hex::decode(&self.message).unwrap(),
                    &pk.compute_tr(),
                )
                .unwrap();
                let sig =
                    hex::decode(&self.signature).unwrap().try_into().expect("signature length");
                match pk.verify_mu(&mu, &sig) {
                    Ok(()) => {
                        if self.test_passed { /* good */
                        } else {
                            panic!("Verification succeeded when it shouldn't have!")
                        }
                    }
                    Err(SignatureError::SignatureVerificationFailed) => {
                        if !self.test_passed {
                        } else {
                            panic!("Verification failed when it should have!")
                        }
                    }
                    _ => panic!("An unexpected error occurred"),
                }
            }
            "ML-DSA-87" => {
                let pk = MLDSA87PublicKey::from_bytes(&hex::decode(&self.pk).unwrap()).unwrap();

                let mu = BustedMuBuilder::compute_mu(
                    &hex::decode(&self.message).unwrap(),
                    &pk.compute_tr(),
                )
                .unwrap();
                let sig =
                    hex::decode(&self.signature).unwrap().try_into().expect("signature length");
                match pk.verify_mu(&mu, &sig) {
                    Ok(()) => {
                        if self.test_passed { /* good */
                        } else {
                            panic!("Verification succeeded when it shouldn't have!")
                        }
                    }
                    Err(SignatureError::SignatureVerificationFailed) => {
                        if !self.test_passed {
                        } else {
                            panic!("Verification failed when it should have!")
                        }
                    }
                    _ => panic!("An unexpected error occurred"),
                }
            }
            val => panic!("Invalid parameter set: {}", val),
        }
    }
}

/// The .rsp vectors give each case a `context`: hex bytes, `zero_length` (an empty context, which
/// still gets the usual prefix), or `none` (no context at all: the internal interface, as for the
/// ACVP files above).
#[test]
#[allow(non_snake_case)]
fn ML_DSA_rsp() {
    // MLDsa44
    let contents = bc_test_data(TEST_DATA_DIR, "mldsa44.rsp");

    let test_cases = MldsaRspTestCase::<false>::parse(contents);
    assert_eq!(test_cases.len(), 150, "mldsa44.rsp: expected 150 cases");
    for test_case in test_cases {
        test_case.run("MLDsa44");
    }

    // MLDsa65
    let contents = bc_test_data(TEST_DATA_DIR, "mldsa65.rsp");

    let test_cases = MldsaRspTestCase::<false>::parse(contents);
    assert_eq!(test_cases.len(), 150, "mldsa65.rsp: expected 150 cases");
    for test_case in test_cases {
        test_case.run("MLDsa65");
    }

    // MLDsa87
    let contents = bc_test_data(TEST_DATA_DIR, "mldsa87.rsp");

    let test_cases = MldsaRspTestCase::<false>::parse(contents);
    assert_eq!(test_cases.len(), 150, "mldsa87.rsp: expected 150 cases");
    for test_case in test_cases {
        test_case.run("MLDsa87");
    }

    // MLDsa44sha512
    let contents = bc_test_data(TEST_DATA_DIR, "mldsa44sha512.rsp");

    let test_cases = MldsaRspTestCase::<true>::parse(contents);
    assert_eq!(test_cases.len(), 150, "mldsa44sha512.rsp: expected 150 cases");
    for test_case in test_cases {
        test_case.run("MLDsa44");
    }

    // MLDsa65sha512
    let contents = bc_test_data(TEST_DATA_DIR, "mldsa65sha512.rsp");

    let test_cases = MldsaRspTestCase::<true>::parse(contents);
    assert_eq!(test_cases.len(), 150, "mldsa65sha512.rsp: expected 150 cases");
    for test_case in test_cases {
        test_case.run("MLDsa65");
    }

    // MLDsa87sha512
    let contents = bc_test_data(TEST_DATA_DIR, "mldsa87sha512.rsp");

    let test_cases = MldsaRspTestCase::<true>::parse(contents);
    assert_eq!(test_cases.len(), 150, "mldsa87sha512.rsp: expected 150 cases");
    for test_case in test_cases {
        test_case.run("MLDsa87");
    }
}

#[derive(Clone)]
struct MldsaRspTestCase<const IS_HASH_MLDSA: bool> {
    count: u32,
    seed: String,
    mlen: u32,
    msg: String,
    pk: String,
    sk: String,
    smlen: u32,
    sm: String,
    message_hash: String,
    message_prime: String,
    context: String,
    /// `context = none`: no context at all, so mu omits the context prefix entirely.
    no_context: bool,
}

impl<const IS_HASH_MLDSA: bool> MldsaRspTestCase<IS_HASH_MLDSA> {
    fn new() -> Self {
        Self {
            count: 0,
            seed: String::new(),
            mlen: 0,
            msg: String::new(),
            pk: String::new(),
            sk: String::new(),
            smlen: 0,
            sm: String::new(),
            message_hash: String::new(),
            message_prime: String::new(),
            context: String::new(),
            no_context: false,
        }
    }

    fn is_full(&self) -> bool {
        !self.seed.is_empty()
    }

    fn parse(data: String) -> Vec<MldsaRspTestCase<IS_HASH_MLDSA>> {
        let mut test_cases = Vec::new();
        let mut test_case = MldsaRspTestCase::new();
        // Whether `test_case` holds a record not yet pushed: the files do not end with a blank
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
                "count" => test_case.count = value.parse().unwrap(),
                "seed" => test_case.seed = value.to_string(),
                "mlen" => test_case.mlen = value.parse().unwrap(),
                "msg" => test_case.msg = value.to_string(),
                "pk" => test_case.pk = value.to_string(),
                "sk" => test_case.sk = value.to_string(),
                "smlen" => test_case.smlen = value.parse().unwrap(),
                "sm" => test_case.sm = value.to_string(),
                "message_hash" => test_case.message_hash = value.to_string(),
                "message_prime" => test_case.message_prime = value.to_string(),
                "context" => {
                    // Set on every record: `test_case` is reused from one record to the next.
                    test_case.no_context = value == "none";
                    test_case.context = match value {
                        "none" | "zero_length" => String::new(),
                        hex => hex.to_string(),
                    };
                }
                val => panic!("Invalid tag: {}", val),
            }
        }

        if pending && test_case.is_full() {
            test_cases.push(test_case);
        }
        test_cases
    }

    /// mu for a plain ML-DSA case: `BustedMuBuilder` for `context = none`, otherwise the usual
    /// context-prefixed mu.
    fn mu(&self, tr: &[u8; 64]) -> [u8; 64] {
        let msg = hex::decode(&self.msg).unwrap();
        if self.no_context {
            BustedMuBuilder::compute_mu(&msg, tr).unwrap()
        } else {
            let mut mb = MuBuilder::from_tr(tr, &hex::decode(&self.context).unwrap()).unwrap();
            mb.do_update(&msg);
            mb.do_final()
        }
    }

    fn run(&self, parameter_set: &str) {
        match parameter_set {
            "MLDsa44" => {
                let mut seed = KeyMaterial256::from_bytes_as_type(
                    &hex::decode(&self.seed).unwrap(),
                    KeyType::Seed,
                )
                .unwrap();
                // For the purposes of the test cases, accept an all-zero seed
                do_hazardous_operations(&mut seed, |seed| {
                    seed.set_key_type(KeyType::Seed)?;
                    seed.set_security_strength(SecurityStrength::_256bit)
                })
                .unwrap();

                let (pk, sk) = MLDSA44PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLDSA44_PK_LEN] =
                    hex::decode(&self.pk).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLDSA44_SK_LEN] =
                    hex::decode(&self.sk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);

                if IS_HASH_MLDSA {
                    // It only tests SHA512
                    let ph: [u8; 64] = SHA512::hash(&hex::decode(&self.msg).unwrap())
                        .as_slice()
                        .try_into()
                        .unwrap();
                    assert_eq!(ph, &*hex::decode(&self.message_hash).unwrap());

                    let sig = sk
                        .as_prehash::<SHA512>()
                        .sign_ph_deterministic(&ph, &*hex::decode(&self.context).unwrap())
                        .unwrap();
                    assert_eq!(sig, &*hex::decode(&self.sm).unwrap());

                    pk.as_prehash::<SHA512>()
                        .verify_ph(
                            &SHA512::hash(&hex::decode(&self.msg).unwrap()),
                            &*hex::decode(&self.context).unwrap(),
                            &sig,
                        )
                        .unwrap_or_else(|_| {
                            panic!(
                                "paramSet: {}, is_hash: {}, count: {}",
                                parameter_set, IS_HASH_MLDSA, self.count
                            )
                        });
                } else {
                    // The vector is for the internal interface, so mu is built without the ctx framing.
                    let mu = self.mu(sk.tr());

                    let sig = sk.sign_mu_deterministic(&mu).unwrap();
                    assert_eq!(
                        sig,
                        &*hex::decode(&self.sm).unwrap(),
                        "paramSet: {}, count: {}",
                        parameter_set,
                        self.count
                    );

                    if self.no_context {
                        pk.verify_mu(&mu, &sig)
                    } else {
                        pk.verify(
                            &hex::decode(&self.msg).unwrap(),
                            &hex::decode(&self.context).unwrap(),
                            &sig,
                        )
                    }
                    .unwrap();
                }
            }
            "MLDsa65" => {
                let mut seed = KeyMaterial256::from_bytes_as_type(
                    &hex::decode(&self.seed).unwrap(),
                    KeyType::Seed,
                )
                .unwrap();
                // for the purposes of the test cases, accept an all-zero seed
                do_hazardous_operations(&mut seed, |seed| {
                    seed.set_key_type(KeyType::Seed)?;
                    seed.set_security_strength(SecurityStrength::_256bit)
                })
                .unwrap();

                let (pk, sk) = MLDSA65PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLDSA65_PK_LEN] =
                    hex::decode(&self.pk).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLDSA65_SK_LEN] =
                    hex::decode(&self.sk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);

                if IS_HASH_MLDSA {
                    // it only tests SHA512
                    let ph: [u8; 64] = SHA512::hash(&hex::decode(&self.msg).unwrap())
                        .as_slice()
                        .try_into()
                        .unwrap();
                    assert_eq!(ph, &*hex::decode(&self.message_hash).unwrap());

                    let sig = sk
                        .as_prehash::<SHA512>()
                        .sign_ph_deterministic(&ph, &*hex::decode(&self.context).unwrap())
                        .unwrap();
                    assert_eq!(sig, &*hex::decode(&self.sm).unwrap());

                    pk.as_prehash::<SHA512>()
                        .verify_ph(
                            &SHA512::hash(&hex::decode(&self.msg).unwrap()),
                            &*hex::decode(&self.context).unwrap(),
                            &sig,
                        )
                        .unwrap_or_else(|_| {
                            panic!(
                                "paramSet: {}, isHash: {}, count: {}",
                                parameter_set, IS_HASH_MLDSA, self.count
                            )
                        });
                } else {
                    // The vector is for the internal interface, so mu is built without the ctx framing.
                    let mu = self.mu(sk.tr());

                    let sig = sk.sign_mu_deterministic(&mu).unwrap();
                    assert_eq!(sig, &*hex::decode(&self.sm).unwrap());

                    if self.no_context {
                        pk.verify_mu(&mu, &sig)
                    } else {
                        pk.verify(
                            &hex::decode(&self.msg).unwrap(),
                            &hex::decode(&self.context).unwrap(),
                            &sig,
                        )
                    }
                    .unwrap();
                }
            }
            "MLDsa87" => {
                let mut seed = KeyMaterial256::from_bytes_as_type(
                    &hex::decode(&self.seed).unwrap(),
                    KeyType::Seed,
                )
                .unwrap();
                // for the purposes of the test cases, accept an all-zero seed
                do_hazardous_operations(&mut seed, |seed| {
                    seed.set_key_type(KeyType::Seed)?;
                    seed.set_security_strength(SecurityStrength::_256bit)
                })
                .unwrap();

                let (pk, sk) = MLDSA87PrivateKey::from_seed(&seed).unwrap();
                let pk_sized: [u8; MLDSA87_PK_LEN] =
                    hex::decode(&self.pk).unwrap().try_into().unwrap();
                assert_eq!(pk.encode(), pk_sized);
                let sk_sized: [u8; MLDSA87_SK_LEN] =
                    hex::decode(&self.sk).unwrap().try_into().unwrap();
                assert_eq!(sk.encode(), sk_sized);

                if IS_HASH_MLDSA {
                    // it only tests SHA512
                    let ph: [u8; 64] = SHA512::hash(&hex::decode(&self.msg).unwrap())
                        .as_slice()
                        .try_into()
                        .unwrap();
                    assert_eq!(ph, &*hex::decode(&self.message_hash).unwrap());

                    let sig = sk
                        .as_prehash::<SHA512>()
                        .sign_ph_deterministic(&ph, &*hex::decode(&self.context).unwrap())
                        .unwrap();
                    assert_eq!(sig, &*hex::decode(&self.sm).unwrap());

                    pk.as_prehash::<SHA512>()
                        .verify_ph(
                            &SHA512::hash(&hex::decode(&self.msg).unwrap()),
                            &*hex::decode(&self.context).unwrap(),
                            &sig,
                        )
                        .unwrap();
                } else {
                    // The vector is for the internal interface, so mu is built without the ctx framing.
                    let mu = self.mu(sk.tr());

                    let sig = sk.sign_mu_deterministic(&mu).unwrap();
                    assert_eq!(sig, &*hex::decode(&self.sm).unwrap());

                    if self.no_context {
                        pk.verify_mu(&mu, &sig)
                    } else {
                        pk.verify(
                            &hex::decode(&self.msg).unwrap(),
                            &hex::decode(&self.context).unwrap(),
                            &sig,
                        )
                    }
                    .unwrap();
                }
            }
            val => panic!("Invalid parameter set: {}", val),
        }
    }
}

/// This builds a "busted" mu where the ctx is absent (not 0-length, but actually not there)
/// just for the sake of compatibility with the bc-test-data tests
pub struct BustedMuBuilder {
    h: SHAKE256,
}

impl BustedMuBuilder {
    /// Algorithm 7
    /// 6: 𝜇 ← H(BytesToBits(𝑡𝑟)||𝑀′, 64)
    pub fn compute_mu(msg: &[u8], tr: &[u8; 64]) -> Result<[u8; 64], SignatureError> {
        let mut mu_builder = Self::do_init(tr)?;
        mu_builder.do_update(msg);
        let mu = mu_builder.do_final();

        Ok(mu)
    }

    /// This function requires the public key hash `tr`, which can be computed from the public key using [`MLDSAPublicKey::compute_tr`].
    pub fn do_init(tr: &[u8; 64] /*ctx: Option<&[u8]>*/) -> Result<Self, SignatureError> {
        // let ctx = match ctx {
        //     Some(ctx) => ctx,
        //     None => &[]
        // };

        // Algorithm 2
        // 1: if |𝑐𝑡𝑥| > 255 then
        // if ctx.len() > 255 {
        //     return Err(SignatureError::LengthError("ctx value is longer than 255 bytes"));
        // }

        // Algorithm 7
        // 6: 𝜇 ← H(BytesToBits(𝑡𝑟)||𝑀', 64)
        let mut mb = Self { h: SHAKE256::new() };
        mb.h.do_update(tr);

        // Algorithm 2
        // 10: 𝑀′ ← BytesToBits(IntegerToBytes(0, 1) ∥ IntegerToBytes(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥) ∥ 𝑀
        // all done together
        // mb.h.do_update(&[0u8]);   // these are the busted lines -- bc-java just doesn't do these in the test code
        // mb.h.do_update(&[ctx.len() as u8]);
        // mb.h.do_update(ctx);

        // now ready to absorb M
        Ok(mb)
    }

    /// Stream a chunk of the message.
    pub fn do_update(&mut self, msg_chunk: &[u8]) {
        self.h.do_update(msg_chunk);
    }

    /// Finalize and return the mu value.
    pub fn do_final(self) -> [u8; 64] {
        // Completion of
        // Algorithm 7
        // 6: 𝜇 ← H(BytesToBits(𝑡𝑟)||𝑀 ′, 64)
        let mut mu = [0u8; 64];
        self.h.into_squeezer().do_output_out(&mut mu);

        mu
    }
}
