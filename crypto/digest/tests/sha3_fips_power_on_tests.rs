//! With the `fips` feature: the first SHA-3-family object runs the SHA-3 self-test, and is made
//! once it has passed; several threads making their first one at once all wait for the one run;
//! on-demand re-runs pass again while the functions stay usable. One test in its own binary, as
//! the self-test status is process-global.

#[path = "sha3_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::traits::{Hash, HashOneShot};
use bouncycastle_digest::sha2::sha256_self_test_status;
use bouncycastle_digest::sha3::{SHA3_256, self_test, self_test_status};
use fips_helpers::{SHA3_256_TC843, make_every_sha3_family_object};
use std::sync::Barrier;

#[test]
fn functions_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the SHA-3 self-test (the KAT's own
    // sponges bypass the gate, so the run does not wait on itself), the others wait for it. No
    // other algorithm's self-test is run.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                let (msg, md) = SHA3_256_TC843;
                assert_eq!(SHA3_256::hash(&msg), md);
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    make_every_sha3_family_object();
    assert_eq!(error_state(), None);

    // On demand: the re-run passes again, and a hash begun before it finishes after.
    let mut held = SHA3_256::new();
    held.do_update(b"ab");
    assert_eq!(self_test(), Ok(()));
    held.do_update(b"c");
    assert_eq!(held.do_final(), SHA3_256::hash(b"abc"));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);

    // The functions stay available while re-runs run on other threads (IG 10.3.E Resolution 5).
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
                make_every_sha3_family_object();
            }
        });
    });
    assert_eq!(error_state(), None);
}
