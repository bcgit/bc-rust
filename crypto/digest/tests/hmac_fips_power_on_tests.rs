//! With the `fips` feature: the first key of an HMAC over SHA-1, SHA-2 or SHA-3 runs the HMAC
//! self-test, and is made once it has passed; several threads making their first key at once all
//! wait for the one run; HMAC over SM3 or RIPEMD-160 is not gated on it; on-demand re-runs pass
//! again while keys stay usable. One test in its own binary, as the self-test status is
//! process-global.

#[path = "hmac_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::hex;
use bouncycastle_core::symmetric_key::MACGenerationKey;
use bouncycastle_digest::hmac::{self_test, self_test_status};
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sm3::SM3;
use fips_helpers::{TC1_DATA, TC1_HMAC_SHA256, assert_every_gated_key_admitted, key};
use std::sync::Barrier;

#[test]
fn keys_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // HMAC over a hash with no self-test does not run HMAC's: its gate is the module-wide one.
    assert!(key::<SM3>().is_ok());
    assert!(key::<RIPEMD160>().is_ok());
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's own key bypasses
    // the gate, so the run does not wait on itself), the others wait for it, and every gated key
    // is made only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_every_gated_key_admitted();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(error_state(), None);

    // A gated key gives the right tag, and a key made before an on-demand re-run gives the same
    // tag after it.
    let held = key::<SHA256>().unwrap();
    let expected: [u8; 32] = hex::decode(TC1_HMAC_SHA256).unwrap().try_into().unwrap();
    assert_eq!(held.mac(TC1_DATA), expected);
    assert_eq!(self_test(), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(held.mac(TC1_DATA), expected);

    // Keys stay available while re-runs run on other threads (IG 10.3.E Resolution 5).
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
                assert_every_gated_key_admitted();
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
