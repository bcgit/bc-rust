//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's
//! `hmac_drbg_self_test` module check that a wrong answer fails the HMAC_DRBG KAT -- puts the
//! module in the error state, which refuses every new HMAC_DRBG, stops the ones that already
//! exist, and cannot be left by re-running. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{
    HMACDRBG_SHA256, HMACDRBG_SHA512, SP800_90A_DRBG, hmac_drbg_self_test,
    hmac_drbg_self_test_status,
};
use fips_helpers::{assert_every_hmac_drbg_constructor_refused, panic_message};

#[test]
fn a_failure_stops_new_and_existing_hmac_drbgs_for_good() {
    assert_eq!(hmac_drbg_self_test(), Ok(()));
    let mut sha256 = HMACDRBG_SHA256::new_from_os();
    let mut sha512 = HMACDRBG_SHA512::default();
    let mut uninstantiated = HMACDRBG_SHA256::new_uninitialized();
    let mut out = [0u8; 16];
    assert_eq!(sha256.next_bytes_out(&mut out), Ok(16));
    assert_eq!(sha512.next_bytes_out(&mut out), Ok(16));

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::Failed);
    assert_every_hmac_drbg_constructor_refused();
    // A re-run does not run and cannot clear it.
    assert_eq!(
        hmac_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::HMAC_DRBG, SelfTestStatus::Failed))
    );
    assert_every_hmac_drbg_constructor_refused();

    // It is the DRBG's own check that stops those made before, ahead of HMAC's or the hash's.
    let refused = |message: Option<String>| {
        let message = message.expect("the DRBG panics");
        assert!(message.starts_with("HMAC_DRBG cannot be used"), "{message}");
        assert!(message.contains("Triple-DES"), "{message}");
    };
    // Every output method, with the buffer left zeroized.
    out.fill(0xAA);
    refused(panic_message(|| sha512.generate_out(b"", &mut out)));
    assert_eq!(out, [0u8; 16]);
    refused(panic_message(|| sha256.next_bytes_out(&mut out)));
    refused(panic_message(|| sha512.next_int()));
    refused(panic_message(|| sha256.fill_keymaterial_out(&mut KeyMaterial256::new())));

    // A reseed and an instantiation stop too, ahead of the error their arguments or the DRBG's
    // state would otherwise get.
    let seed = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
    let not_a_seed = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::MACKey).unwrap();
    refused(panic_message(|| sha512.reseed(&seed, b"")));
    refused(panic_message(|| sha512.reseed(&not_a_seed, b"")));
    refused(panic_message(|| uninstantiated.reseed(&seed, b"")));
    let strength = SecurityStrength::_128bit;
    refused(panic_message(|| {
        uninstantiated.instantiate(false, seed.clone(), &seed, b"", strength)
    }));
    refused(panic_message(|| uninstantiated.instantiate(true, seed.clone(), &seed, b"", strength)));
    refused(panic_message(|| sha256.instantiate(false, seed.clone(), &seed, b"", strength)));
}
