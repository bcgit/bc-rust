//! With the `fips` feature: the first SHA-1 hash runs the SHA-1 self-test, and only that one, and
//! is made once it has passed; several threads making their first hash at once all wait for the
//! one run; an HMAC-SHA-1 key runs HMAC's self-test too; on-demand re-runs pass again while
//! hashes stay usable. One test in its own binary, as the self-test statuses are process-global.

#[path = "sha1_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::traits::{Hash, HashOneShot};
use bouncycastle_digest::hmac;
use bouncycastle_digest::sha1::{SHA1, self_test, self_test_status};
use bouncycastle_digest::sha2::{sha256_self_test_status, sha512_self_test_status};
use fips_helpers::make_every_sha1_hash;
use std::sync::Barrier;

#[test]
fn hashes_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(hmac::self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the SHA-1 self-test (the KAT's own hash
    // bypasses the gate, so the run does not wait on itself), the others wait for it, and neither
    // SHA-2 self-test is run.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                let _ = SHA1::hash(b"");
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    // A SHA-1 hash alone runs no other self-test; the HMAC-SHA-1 key then runs HMAC's, which is
    // over a SHA-2 hash of its own and runs neither public SHA-2 self-test.
    assert_eq!(hmac::self_test_status(), SelfTestStatus::NotRun);
    make_every_sha1_hash();
    assert_eq!(hmac::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // On demand: the re-run passes again, and a hash begun before it finishes after.
    let mut held = SHA1::new();
    held.do_update(b"ab");
    assert_eq!(self_test(), Ok(()));
    held.do_update(b"c");
    assert_eq!(held.do_final(), SHA1::hash(b"abc"));
    assert_eq!(self_test_status(), SelfTestStatus::Passed);

    // Hashes stay available while re-runs run on other threads (IG 10.3.E Resolution 5).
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
                make_every_sha1_hash();
            }
        });
    });
    assert_eq!(error_state(), None);
}
