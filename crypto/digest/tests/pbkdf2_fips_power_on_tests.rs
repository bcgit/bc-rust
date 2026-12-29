//! With the `fips` feature: the first derivation of a PBKDF2 over SHA-1, SHA-2 or SHA-3 runs the
//! PBKDF2 self-test, and goes ahead once it has passed; several threads deriving at once all wait
//! for the one run; PBKDF2 over SM3 or RIPEMD-160 does not run it; on-demand re-runs pass again
//! while PBKDF2 stays usable. One test in its own binary, as the self-test status is
//! process-global.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::hmac;
use bouncycastle_digest::pbkdf2::hazmat::derive_key_allow_weak_out;
use bouncycastle_digest::pbkdf2::{self_test, self_test_status};
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sm3::SM3;
use core::num::NonZeroU32;
use fips_helpers::{assert_every_gated_pbkdf2_admitted, pbkdf2, pbkdf2_plain};
use std::sync::Barrier;

/// RFC 7914 Section 11's first PBKDF2-HMAC-SHA-256 vector: P = "passwd", S = "salt", c = 1. Its
/// password is under 14 bytes, so it is derived through the form that takes one.
const RFC_7914: &str = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
                        49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";

fn rfc_7914() -> Vec<u8> {
    let password = KeyMaterial::<6>::from_bytes_as_type(b"passwd", KeyType::Unknown).unwrap();
    let mut out = KeyMaterial::<64>::new();
    derive_key_allow_weak_out::<SHA256>(&password, b"salt", NonZeroU32::MIN, 64, &mut out).unwrap();
    out.ref_to_bytes().to_vec()
}

#[test]
fn derives_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // PBKDF2 over a hash that is not approved does not run the self-test.
    assert_eq!(pbkdf2::<SM3>().0, Ok(32));
    assert_eq!(pbkdf2_plain::<RIPEMD160>().0, Ok(32));
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's own PBKDF2
    // bypasses the gate, so the run does not wait on itself), the others wait for it, and every
    // gated PBKDF2 derives only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_every_gated_pbkdf2_admitted();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(hmac::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);

    // A gated PBKDF2 gives the right answer, before and after an on-demand re-run.
    let expected = hex::decode(RFC_7914).unwrap();
    assert_eq!(rfc_7914(), expected);
    assert_eq!(self_test(), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(rfc_7914(), expected);

    // PBKDF2 stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..10 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..10 {
                assert_every_gated_pbkdf2_admitted();
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
