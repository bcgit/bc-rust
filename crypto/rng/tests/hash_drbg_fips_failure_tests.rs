//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's `self_test`
//! module check that a wrong answer fails the Hash_DRBG KAT -- puts the module in the error
//! state, which refuses every new Hash_DRBG, stops the ones that already exist, and cannot be
//! left by re-running. Its own test binary, as the error state is process-global and permanent.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::KeyMaterial256;
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::{
    HashDRBG_SHA256, HashDRBG_SHA512, SP800_90A_DRBG, self_test, self_test_status,
};
use fips_helpers::{assert_every_constructor_refused, panic_message};

#[test]
fn a_failure_stops_new_and_existing_drbgs_for_good() {
    assert_eq!(self_test(), Ok(()));
    let mut sha256 = HashDRBG_SHA256::new_from_os();
    let mut sha512 = HashDRBG_SHA512::new_from_os();
    let mut out = [0u8; 16];
    assert_eq!(sha256.next_bytes_out(&mut out), Ok(16));

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_constructor_refused();
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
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
}
