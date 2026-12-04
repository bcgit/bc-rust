//! With the `fips` feature: the first AES key runs the AES self-test, and is made once it has
//! passed; several threads asking for their first key at once all wait for the one run and all
//! get keys; on-demand re-runs pass again while keys stay usable. One test in its own binary, as
//! the self-test status is process-global.

#[path = "aes_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::symmetric_key::AEADEncryptionKey;
use bouncycastle_symmetric::aes::{self_test, self_test_status};
use fips_helpers::{assert_every_key_admitted, gcm_key};
use std::sync::Barrier;

#[test]
fn keys_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's own keys bypass
    // the gate, so the run does not wait on itself), the others wait for it, and every kind of key
    // is made only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_every_key_admitted();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    let held = gcm_key().expect("AES is available");
    let mut ct = [0u8; 4];
    let (_, tag) = held.encrypt_detached_nonce_out(&[0; 12], b"", b"data", &mut ct).unwrap();

    // On demand: the re-run passes again, and a key made before it gives the same answer after.
    assert_eq!(self_test(), Ok(()));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_every_key_admitted();
    let mut ct_again = [0u8; 4];
    let (_, tag_again) =
        held.encrypt_detached_nonce_out(&[0; 12], b"", b"data", &mut ct_again).unwrap();
    assert_eq!((ct, tag), (ct_again, tag_again));
    assert_eq!(error_state(), None);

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
            for _ in 0..200 {
                assert!(gcm_key().is_ok(), "a key refused during a re-run");
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
}
