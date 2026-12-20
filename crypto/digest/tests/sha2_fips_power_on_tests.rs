//! With the `fips` feature: the first hash of each SHA-2 family runs that family's self-test, and
//! only that one, and is made once it has passed; several threads making their first hash at once
//! all wait for the one run; on-demand re-runs pass again while hashes stay usable. One test in
//! its own binary, as the self-test statuses are process-global.

#[path = "sha2_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::traits::{Hash, HashOneShot};
use bouncycastle_digest::sha2::{
    SHA224, SHA384, sha256_self_test, sha256_self_test_status, sha512_self_test,
    sha512_self_test_status,
};
use fips_helpers::{make_every_sha256_family_hash, make_every_sha512_family_hash};
use std::sync::Barrier;

#[test]
fn hashes_on_first_use_and_through_re_runs() {
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::NotRun);

    // First use of the SHA-256 family, from several threads at once: one runs the SHA-256
    // self-test (the KAT's own hashes bypass the gate, so the run does not wait on itself), the
    // others wait for it, and SHA-512's is not run.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                make_every_sha256_family_hash();
                assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(sha512_self_test_status(), SelfTestStatus::NotRun);

    // SHA-384 is in the SHA-512 family: its first hash runs the SHA-512 self-test.
    let _ = SHA384::hash(b"");
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Passed);
    make_every_sha512_family_hash();
    assert_eq!(error_state(), None);

    // On demand: the re-runs pass again, and a hash begun before them finishes after.
    let mut held = SHA224::new();
    held.do_update(b"ab");
    assert_eq!(sha256_self_test(), Ok(()));
    assert_eq!(sha512_self_test(), Ok(()));
    held.do_update(b"c");
    assert_eq!(held.do_final(), SHA224::hash(b"abc"));
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Passed);

    // Hashes stay available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..50 {
                    assert_eq!(sha256_self_test(), Ok(()));
                    assert_eq!(sha512_self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..200 {
                make_every_sha256_family_hash();
                make_every_sha512_family_hash();
            }
        });
    });
    assert_eq!(error_state(), None);
}
