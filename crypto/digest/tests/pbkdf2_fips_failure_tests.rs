//! With the `fips` feature: a self-test failure after power-on, another algorithm's, puts the
//! module in the error state, which refuses every PBKDF2 over SHA-1, SHA-2 or SHA-3 and cannot be
//! left by re-running. PBKDF2 over SM3 has no self-test and is refused by the module-wide gate.
//! `pbkdf2_fips_corrupt_kat_tests` has PBKDF2's own failure. Its own test binary, as the error
//! state is process-global and permanent.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::hmac::HMACParams;
use bouncycastle_digest::pbkdf2::{PBKDF2, hazmat::pbkdf2_into, self_test, self_test_status};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sm3::SM3;
use core::num::NonZeroU32;
use fips_helpers::{
    assert_every_gated_pbkdf2_admitted, assert_every_gated_pbkdf2_refused, ikm, pbkdf2,
    pbkdf2_plain,
};

/// The gate answers before the lengths and the keys are looked at: a zero length, one more than
/// the output holds, and no keys, each of which is an `InvalidLength` in an operational module.
fn assert_refused_before_the_arguments<H: HMACParams>() {
    let refused = Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    let one = NonZeroU32::MIN;
    let mut small = KeyMaterial::<8>::new();
    for len in [0, 9] {
        assert_eq!(PBKDF2::<H>::derive_key_out(&ikm(), b"", one, len, &mut small), refused);
    }
    assert_eq!(pbkdf2_into::<H>(&[&ikm()], b"", one, &mut []), refused);
    assert_eq!(pbkdf2_into::<H>(&[], b"", one, &mut [0; 8]), refused);
}

#[test]
fn a_failure_stops_every_derivation_for_good() {
    assert_eq!(self_test(), Ok(()));
    assert_every_gated_pbkdf2_admitted();

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_gated_pbkdf2_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::PBKDF2, SelfTestStatus::Failed))
    );
    assert_every_gated_pbkdf2_refused(SelfTestStatus::Failed);

    // PBKDF2 over SM3: the module-wide gate, with the output zeroized too.
    let refused = Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    let (result, out) = pbkdf2::<SM3>();
    assert_eq!(result, refused);
    assert_eq!(out.key_type(), KeyType::Zeroized);
    assert_eq!(pbkdf2_plain::<SM3>(), (refused, [0; 32]));

    assert_refused_before_the_arguments::<SHA256>();
    assert_refused_before_the_arguments::<SM3>();
}
