//! With the `fips` feature: the first derivation of an HKDF over SHA-2 or SHA-3 runs the HKDF
//! self-test, and goes ahead once it has passed; several threads deriving at once all wait for
//! the one run; HKDF over SM3 or RIPEMD-160 is not gated; on-demand re-runs pass again while HKDF
//! stays usable. One test in its own binary, as the self-test status is process-global.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::hkdf::{HKDF_SHA256, self_test, self_test_status};
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sm3::SM3;
use fips_helpers::{TC3_IKM, TC3_OKM, assert_every_gated_hkdf_admitted, hkdf};
use std::sync::Barrier;

/// RFC 5869 Test Case 3 through `HKDF_SHA256`'s `KDF` derivation (absent salt, empty info).
fn tc3() -> [u8; 42] {
    let ikm =
        KeyMaterial::<22>::from_bytes_as_type(&TC3_IKM, KeyType::CryptographicRandom).unwrap();
    let okm = HKDF_SHA256::new().derive_key::<42>(&ikm, b"").unwrap();
    okm.ref_to_bytes().try_into().unwrap()
}

#[test]
fn derives_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // HKDF over a hash that is not approved does not run the self-test.
    assert_eq!(hkdf::<SM3>().0, Ok(32));
    assert_eq!(hkdf::<RIPEMD160>().0, Ok(32));
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's own HKDF
    // bypasses the gate, so the run does not wait on itself), the others wait for it, and every
    // gated HKDF derives only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_every_gated_hkdf_admitted();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(error_state(), None);

    // A gated HKDF gives the right answer, before and after an on-demand re-run.
    let expected: [u8; 42] = hex::decode(TC3_OKM).unwrap().try_into().unwrap();
    assert_eq!(tc3(), expected);
    assert_eq!(self_test(), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(tc3(), expected);

    // HKDF stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..50 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..50 {
                assert_every_gated_hkdf_admitted();
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
