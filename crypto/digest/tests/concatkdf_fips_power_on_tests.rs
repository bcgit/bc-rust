//! With the `fips` feature: the first derivation of the one-step KDF over SHA-2 or SHA-3 runs its
//! self-test, and goes ahead once it has passed; several threads deriving at once all wait for
//! the one run; on-demand re-runs pass again while the KDF stays usable. One test in its own
//! binary, as the self-test status is process-global.

#[path = "kdf_fips_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::concatkdf::{ConcatKDF_SHA256, self_test, self_test_status};
use fips_helpers::{assert_every_gated_concatkdf_admitted, ikm};
use std::sync::Barrier;

fn derive() -> [u8; 32] {
    let okm = ConcatKDF_SHA256::new().derive_key::<32>(&ikm(), b"info").unwrap();
    okm.ref_to_bytes().try_into().unwrap()
}

#[test]
fn derives_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's own instance
    // bypasses the gate, so the run does not wait on itself), the others wait for it, and every
    // gated instance derives only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_every_gated_concatkdf_admitted();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(error_state(), None);

    // A derivation gives the same keying material before and after an on-demand re-run.
    let before = derive();
    assert_eq!(self_test(), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(derive(), before);

    // The KDF stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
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
                assert_every_gated_concatkdf_admitted();
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
