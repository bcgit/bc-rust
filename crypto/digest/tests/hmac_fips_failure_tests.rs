//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `hmac::self_test` check
//! that a wrong answer fails the HMAC KAT -- puts the module in the error state, which refuses
//! every new key of an HMAC over SHA-1, SHA-2 or SHA-3, stops the keys and workers that already
//! exist, and cannot be left by re-running. HMAC over SM3 is refused too, by the module-wide gate
//! (`module_gate_fips_failure_tests`). Its own test binary, as the error state is process-global
//! and permanent.

#[path = "hmac_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::{MACError, RNGError};
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey, MACVerificationKey};
use bouncycastle_core::traits::{MACGenerator, MACVerifier, RNG};
use bouncycastle_digest::hmac::{HMACKey, self_test, self_test_status};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_digest::sm3::SM3;
use fips_helpers::{TC1_DATA, assert_every_gated_key_refused, key, panics};

#[test]
fn a_failure_stops_new_and_existing_keys_for_good() {
    assert_eq!(self_test(), Ok(()));
    let sha2_key = key::<SHA256>().unwrap();
    let sha3_key = key::<SHA3_256>().unwrap();
    let mut sha2_worker = sha2_key.create_generator();
    sha2_worker.do_update(TC1_DATA);
    // A SHA-3 worker that has taken its data, and one that has not: HMAC's own checks stop both,
    // whether or not the hash underneath has a gate of its own.
    let mut sha3_worker = sha3_key.create_generator();
    sha3_worker.do_update(TC1_DATA);
    let mut sha3_verifier = sha3_key.create_verifier();
    let tag = sha3_key.mac(TC1_DATA);

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_gated_key_refused(SelfTestStatus::Failed);
    // `generate` refuses as `from_key_material` does, rather than tripping the hash's own gate
    // on the way, and `keygen_from_rng` hands out no key material, over a hash with a self-test
    // or without. The RNG is not a gated DRBG, so the refusals are HMAC's, and they come before
    // anything is drawn from it: its next bytes are still its first.
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 32, _>(|i| i as u8));
    assert_eq!(
        HMACKey::<SHA256>::generate(&mut rng).err(),
        Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        HMACKey::<SHA256>::keygen_from_rng(&mut rng).err(),
        Some(RNGError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        HMACKey::<SM3>::keygen_from_rng(&mut rng).err(),
        Some(RNGError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    let mut next = [0xFFu8; 4];
    assert_eq!(rng.next_bytes_out(&mut next), Ok(4));
    assert_eq!(next, [0, 1, 2, 3]);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::HMAC, SelfTestStatus::Failed))
    );
    assert_every_gated_key_refused(SelfTestStatus::Failed);
    // So is HMAC-SM3, which has no self-test and passes the module-wide gate.
    assert_eq!(key::<SM3>().err(), Some(MACError::SelfTestNotPassed(SelfTestStatus::Failed)));

    // The keys and workers made before the failure produce nothing more.
    assert!(panics(|| sha2_key.mac(TC1_DATA)));
    assert!(panics(|| sha3_key.mac(TC1_DATA)));
    assert!(panics(|| sha2_worker.do_final()));
    assert!(panics(|| sha3_worker.do_final()));
    assert!(panics(|| sha3_verifier.do_update(TC1_DATA)));
    assert!(panics(|| sha3_key.verify(b"", &tag)));
}
