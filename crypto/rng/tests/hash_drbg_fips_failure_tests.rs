//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's `hash_drbg_self_test`
//! module check that a wrong answer fails the Hash_DRBG KAT -- puts the module in the error
//! state, which refuses every new Hash_DRBG, stops the ones that already exist, and cannot be
//! left by re-running. Its own test binary, as the error state is process-global and permanent.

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
    HashDRBG_SHA256, HashDRBG_SHA512, SP800_90A_DRBG, hash_drbg_self_test,
    hash_drbg_self_test_status,
};
use fips_helpers::{assert_every_constructor_refused, panic_message};

#[test]
fn a_failure_stops_new_and_existing_drbgs_for_good() {
    assert_eq!(hash_drbg_self_test(), Ok(()));
    let mut sha256 = HashDRBG_SHA256::new_from_os();
    let mut sha512 = HashDRBG_SHA512::new_from_os();
    let mut out = [0u8; 16];
    assert_eq!(sha256.next_bytes_out(&mut out), Ok(16));
    let mut uninstantiated = HashDRBG_SHA256::new_uninitialized();

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(hash_drbg_self_test_status(), SelfTestStatus::Failed);
    assert_every_constructor_refused();
    // A re-run does not run and cannot clear it.
    assert_eq!(
        hash_drbg_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::Hash_DRBG, SelfTestStatus::Failed))
    );
    assert_every_constructor_refused();

    // The DRBGs made before the failure produce nothing more, through every output method, and
    // it is the DRBG's own check that stops them, before any hash runs.
    let stopped = |message: Option<String>| {
        let message = message.expect("the DRBG panics");
        assert!(message.starts_with("Hash_DRBG cannot be used"), "{message}");
        assert!(message.contains("Triple-DES"), "{message}");
    };
    stopped(panic_message(|| sha256.next_bytes_out(&mut out)));
    stopped(panic_message(|| sha512.next_int()));
    stopped(panic_message(|| sha512.generate_out(b"", &mut out)));
    stopped(panic_message(|| sha256.fill_keymaterial_out(&mut KeyMaterial256::new())));

    // Nor does one take anything in: a reseed and an instantiation stop too, ahead of the
    // error their arguments or the DRBG's state would otherwise get. HMAC_DRBG, the crate's
    // other DRBG algorithm, is tested in `hmac_drbg_fips_failure_tests`.
    let seed = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::Seed).unwrap();
    let not_a_seed = KeyMaterial256::from_bytes_as_type(&[0x5A; 32], KeyType::MACKey).unwrap();
    stopped(panic_message(|| sha512.reseed(&seed, b"")));
    stopped(panic_message(|| sha512.reseed(&not_a_seed, b"")));
    stopped(panic_message(|| uninstantiated.reseed(&seed, b"")));
    let strength = SecurityStrength::_128bit;
    stopped(panic_message(|| {
        uninstantiated.instantiate(false, seed.clone(), &seed, b"", strength)
    }));
    stopped(panic_message(|| uninstantiated.instantiate(true, seed.clone(), &seed, b"", strength)));
    stopped(panic_message(|| sha256.instantiate(false, seed.clone(), &seed, b"", strength)));
}
