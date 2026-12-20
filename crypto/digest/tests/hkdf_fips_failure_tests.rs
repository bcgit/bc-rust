//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `hkdf::self_test` check
//! that a wrong answer fails the HKDF KAT -- puts the module in the error state, which refuses
//! every derivation of an HKDF over SHA-2 or SHA-3, stops a streaming extract already in
//! progress, and cannot be left by re-running. HKDF over SM3 is not gated. Its own test binary,
//! as the error state is process-global and permanent.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::hkdf::{HKDF, self_test, self_test_status};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sm3::SM3;
use fips_helpers::{assert_every_gated_hkdf_refused, hkdf, ikm, panics};

#[test]
fn a_failure_stops_new_and_running_derivations_for_good() {
    assert_eq!(self_test(), Ok(()));
    let salt = KeyMaterial::<16>::from_bytes_as_type(&[0x01; 16], KeyType::MACKey).unwrap();
    let mut extract = HKDF::<SHA256>::new();
    extract.do_extract_init(&salt).unwrap();
    extract.do_extract_update_key(&ikm()).unwrap();

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_gated_hkdf_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::HKDF, SelfTestStatus::Failed))
    );
    assert_every_gated_hkdf_refused(SelfTestStatus::Failed);
    // HKDF-SM3 is outside the self-tests.
    assert_eq!(hkdf::<SM3>().0, Ok(32));

    // The extract begun before the failure takes no more input and gives no PRK.
    assert!(panics(|| extract.do_extract_update_bytes(b"more")));
}
