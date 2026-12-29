//! With the `fips` feature: the validation of a key pair waits for the RSA self-test and runs it on
//! first use, ahead of any look at its RNG, for a signature key and a key-establishment one. Its
//! own test binary, as the status is process-global; the refusals once the module has failed are
//! in the `rsa_signature_fips_failure*` binaries.

mod rsa_module_gate_common;

use bouncycastle_core::errors::{KEMError, RNGError, SignatureError};
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_digest::sha2::sha256_self_test_status;
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PSS_SHA256, RSA2048KEMPrivateKey};
use bouncycastle_modexp::rsa::{RSAPrivateKey, self_test_status};
use bouncycastle_rng::DefaultRNG;
use rsa_module_gate_common::{E, P, Q, weak_rng};

const WEAK: RNGError = RNGError::SecurityStrengthInsufficientForAlgorithm;

#[test]
fn key_pair_validation_on_first_use() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // The keys are made without the self-test.
    let key = RSAPrivateKey::<RSA2048_PSS_SHA256>::from_primes(&P, &Q, E).unwrap();
    let kem_key = RSA2048KEMPrivateKey::from_primes(&P, &Q, E).unwrap();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // The first validation runs the self-test, and only then refuses its RNG.
    assert_eq!(key.components().validate(&mut weak_rng()), Err(SignatureError::RNGError(WEAK)));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);

    assert_eq!(kem_key.validate(&mut weak_rng()), Err(KEMError::RNGError(WEAK)));
    assert_eq!(key.components().validate(&mut DefaultRNG::default()), Ok(()));
    assert_eq!(kem_key.validate(&mut DefaultRNG::default()), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
