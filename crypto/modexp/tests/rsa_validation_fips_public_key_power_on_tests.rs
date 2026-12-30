//! With the `fips` feature: the validation of a received public key waits for the RSA self-test and
//! runs it on first use, ahead of any look at its RNG. Its own test binary, as the status is
//! process-global; the refusals once the module has failed are in the `rsa_signature_fips_failure*`
//! binaries.

mod rsa_module_gate_common;

use bouncycastle_core::errors::{KEMError, RNGError};
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_modexp::rsa::rsa_2048::RSA2048KEMPublicKey;
use bouncycastle_modexp::rsa::{RSA2048, RSASigningSize, self_test_status};
use bouncycastle_rng::DefaultRNG;
use rsa_module_gate_common::{E, P, Q, weak_rng};

#[test]
fn public_key_validation_on_first_use() {
    let pk = RSA2048KEMPublicKey::new(&RSA2048::modulus_from_primes(&P, &Q), E).unwrap();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // The first validation runs the self-test, and only then refuses its RNG.
    assert_eq!(
        pk.validate(&mut weak_rng()),
        Err(KEMError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    );
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(pk.validate(&mut DefaultRNG::default()), Ok(()));
    assert_eq!(error_state(), None);
}
