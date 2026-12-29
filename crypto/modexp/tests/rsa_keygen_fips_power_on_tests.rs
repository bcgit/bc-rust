//! With the `fips` feature: RSA key generation waits for the RSA self-test and runs it on first
//! use, ahead of any look at its RNG, and every route to a key pair then gives one that has passed
//! its pair-wise consistency test. A key made from its numbers runs neither. Its own test binary,
//! as the status is process-global. What a pair that fails the test does is the unit test
//! `a_failed_pct_in_key_generation_enters_the_error_state`, since no pair the generator makes does;
//! the refusals once the module has failed are in the `rsa_signature_fips_failure*` binaries.

mod rsa_module_gate_common;

use bouncycastle_core::errors::{RNGError, SignatureError};
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::sha256_self_test_status;
use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
use bouncycastle_modexp::rsa::{RSAPrivateKey, self_test_status};
use rsa_module_gate_common::{E, P, Q, generate_keys, weak_rng};

type Key = RSAPrivateKey<RSA2048_PSS_SHA256>;

#[test]
fn key_generation_on_first_use() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // A key from outside is made without the self-test, which its first signature runs.
    Key::from_primes(&P, &Q, E).unwrap();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // The first key generation runs the self-test, and only then refuses its RNG.
    assert_eq!(
        Key::generate(&mut weak_rng()).err(),
        Some(SignatureError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    );
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);

    generate_keys();
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
