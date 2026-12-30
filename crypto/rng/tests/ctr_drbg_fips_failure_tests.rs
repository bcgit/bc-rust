//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's
//! `ctr_drbg_self_test` module check that a wrong answer fails the CTR_DRBG KAT -- puts the
//! module in the error state, which refuses every new CTR_DRBG, stops the ones that already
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
    CTRDRBG_AES128, CTRDRBG_AES256, SP800_90A_DRBG, ctr_drbg_self_test, ctr_drbg_self_test_status,
};
use fips_helpers::{assert_every_ctr_drbg_constructor_refused, panic_message};

#[test]
fn a_failure_stops_new_and_existing_ctr_drbgs_for_good() {
    assert_eq!(ctr_drbg_self_test(), Ok(()));
    let mut aes128 = CTRDRBG_AES128::new_from_os();
    let mut aes256 = CTRDRBG_AES256::default();
    let mut uninstantiated = CTRDRBG_AES128::new_uninitialized();
    let mut out = [0u8; 16];
    assert_eq!(aes128.next_bytes_out(&mut out), Ok(16));
    assert_eq!(aes256.next_bytes_out(&mut out), Ok(16));

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Failed);
    assert_every_ctr_drbg_constructor_refused();
    // A re-run does not run and cannot clear it.
    assert_eq!(
        ctr_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::CTR_DRBG, SelfTestStatus::Failed))
    );
    assert_every_ctr_drbg_constructor_refused();

    // It is the DRBG's own check that stops those made before, ahead of AES's.
    let refused = |message: Option<String>| {
        let message = message.expect("the DRBG panics");
        assert!(message.starts_with("CTR_DRBG cannot be used"), "{message}");
        assert!(message.contains("Triple-DES"), "{message}");
    };
    // Every output method, with the buffer left zeroized.
    out.fill(0xAA);
    refused(panic_message(|| aes256.generate_out(b"", &mut out)));
    assert_eq!(out, [0u8; 16]);
    refused(panic_message(|| aes128.next_bytes_out(&mut out)));
    refused(panic_message(|| aes256.next_int()));
    refused(panic_message(|| aes128.fill_keymaterial_out(&mut KeyMaterial256::new())));

    // A reseed and an instantiation stop too, ahead of the error their arguments or the DRBG's
    // state would otherwise get.
    let seed = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
    let not_a_seed = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::MACKey).unwrap();
    refused(panic_message(|| aes256.reseed(&seed, b"")));
    refused(panic_message(|| aes256.reseed(&not_a_seed, b"")));
    refused(panic_message(|| uninstantiated.reseed(&seed, b"")));
    let strength = SecurityStrength::_128bit;
    refused(panic_message(|| {
        uninstantiated.instantiate(false, seed.clone(), &seed, b"", strength)
    }));
    refused(panic_message(|| uninstantiated.instantiate(true, seed.clone(), &seed, b"", strength)));
    refused(panic_message(|| aes128.instantiate(false, seed.clone(), &seed, b"", strength)));
}
