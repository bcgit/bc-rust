//! With the `fips` feature: CTR_DRBG has no self-test of its own, so it is made without running
//! another DRBG's, through the module-wide gate, and in the module's error state none is made and
//! those that already exist stop. Its own test binary, as the error state is process-global and
//! permanent.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{
    CTRDRBG_AES128, CTRDRBG_AES192_NoDF, CTRDRBG_AES256, SP800_90A_DRBG,
    hash_drbg_self_test_status, hmac_drbg_self_test_status,
};
use fips_helpers::panic_message;

#[test]
fn the_error_state_stops_new_and_existing_ctr_drbgs() {
    let mut aes128 = CTRDRBG_AES128::new_from_os();
    let mut aes256 = CTRDRBG_AES256::default();
    let mut uninstantiated = CTRDRBG_AES128::new_uninitialized();
    let mut out = [0u8; 16];
    assert_eq!(aes128.next_bytes_out(&mut out), Ok(16));
    assert_eq!(aes256.next_bytes_out(&mut out), Ok(16));
    // Nothing here ran, or claims to have run, a DRBG self-test.
    assert_eq!(hash_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::NotRun);
    // Its AES is self-tested, and the first use ran that.
    assert_eq!(bouncycastle_symmetric::aes::self_test_status(), SelfTestStatus::Passed);

    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));

    // It is the DRBG's own check that refuses, before AES's.
    let refused = |message: Option<String>| {
        let message = message.expect("the DRBG panics");
        assert!(message.starts_with("CTR_DRBG cannot be used"), "{message}");
        assert!(message.contains("Triple-DES"), "{message}");
    };
    refused(panic_message(CTRDRBG_AES128::new_from_os));
    refused(panic_message(CTRDRBG_AES256::new_from_os));
    refused(panic_message(CTRDRBG_AES128::default));
    refused(panic_message(CTRDRBG_AES256::default));
    refused(panic_message(CTRDRBG_AES128::new_uninitialized));
    refused(panic_message(CTRDRBG_AES256::new_uninitialized));
    refused(panic_message(CTRDRBG_AES192_NoDF::new_uninitialized));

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
