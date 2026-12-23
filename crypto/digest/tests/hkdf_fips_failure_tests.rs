//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `hkdf::self_test` check
//! that a wrong answer fails the HKDF KAT -- puts the module in the error state, which refuses
//! every derivation of an HKDF over SHA-2 or SHA-3, stops a streaming extract already in
//! progress, and cannot be left by re-running. HKDF over SM3 has no self-test and is refused by
//! the module-wide gate. Its own test binary, as the error state is process-global and permanent.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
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
    let mut taking_bytes = HKDF::<SHA256>::new();
    taking_bytes.do_extract_init(&salt).unwrap();
    taking_bytes.do_extract_update_bytes(b"x").unwrap();
    let mut uninitialized = HKDF::<SHA256>::new();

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
    // HKDF-SM3 has no self-test; the module-wide gate refuses it, and zeroizes its output.
    let (result, out) = hkdf::<SM3>();
    assert_eq!(result, Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed)));
    assert_eq!(out.key_type(), KeyType::Zeroized);

    // Nor is an expansion's length looked at first: zero, over 255*HashLen and more than the
    // output holds each get the gate's answer.
    let refused = Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    let mut small = KeyMaterial::<8>::new();
    assert_eq!(HKDF::<SHA256>::expand_out(&ikm(), b"", 0, &mut small), refused);
    assert_eq!(HKDF::<SHA256>::expand_out(&ikm(), b"", 255 * 32 + 1, &mut small), refused);
    assert_eq!(HKDF::<SHA256>::expand_out(&ikm(), b"", 32, &mut small), refused);
    assert_eq!(HKDF::<SM3>::expand_out(&ikm(), b"", 0, &mut small), refused);
    assert_eq!(HKDF::<SM3>::expand_out(&ikm(), b"", 32, &mut small), refused);

    // The extract begun before the failure takes no more input and gives no PRK, and neither
    // does one in a state that would refuse the call.
    assert!(panics(|| extract.do_extract_update_bytes(b"more")));
    assert!(panics(|| taking_bytes.do_extract_update_key(&ikm())));
    assert!(panics(|| uninitialized.do_extract_update_key(&ikm())));
    assert!(panics(|| uninitialized.do_extract_update_bytes(b"x")));
    assert!(panics(|| uninitialized.do_extract_final_out(&mut KeyMaterial::<64>::new())));
    assert!(panics(|| HKDF::<SHA256>::new().do_extract_final()));
}
