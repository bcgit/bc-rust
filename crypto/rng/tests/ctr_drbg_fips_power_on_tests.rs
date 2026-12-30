//! With the `fips` feature: the first CTR_DRBG created runs the AES and CTR_DRBG self-tests, and
//! not Hash_DRBG's or HMAC_DRBG's, and is made once they have passed; several threads creating
//! their first DRBG at once all wait for the one run; on-demand re-runs pass again while DRBGs
//! stay usable. One test in its own binary, as the self-test status is process-global.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::{
    CTRDRBG_AES256, ctr_drbg_self_test, ctr_drbg_self_test_status, hash_drbg_self_test_status,
    hmac_drbg_self_test_status,
};
use bouncycastle_symmetric::aes;
use fips_helpers::assert_every_ctr_drbg_constructor_admitted;
use std::sync::Barrier;

#[test]
fn drbgs_on_first_use_and_through_re_runs() {
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(aes::self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's own DRBGs
    // bypass the gate, so the run does not wait on itself), the others wait for it, and every
    // DRBG is made only after it has passed, AES's having run first.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_every_ctr_drbg_constructor_admitted();
                assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(aes::self_test_status(), SelfTestStatus::Passed);
    // The other DRBGs' are other algorithms' self-tests (IG 10.3.A Resolution 6), left to their
    // first use.
    assert_eq!(hash_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // A DRBG made before an on-demand re-run still generates after it.
    let mut held = CTRDRBG_AES256::new_from_os();
    let mut out = [0u8; 32];
    assert_eq!(held.next_bytes_out(&mut out), Ok(32));
    assert_eq!(ctr_drbg_self_test(), Ok(()));
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(held.next_bytes_out(&mut out), Ok(32));

    // DRBGs stay available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..50 {
                    assert_eq!(ctr_drbg_self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..50 {
                assert_every_ctr_drbg_constructor_admitted();
            }
        });
    });
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
