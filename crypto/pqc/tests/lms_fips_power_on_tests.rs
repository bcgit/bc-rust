//! With the `fips` feature: decoding, encoding, copying and printing an LMS or HSS public key
//! never runs the LMS self-test; the first verification runs the SHA-256, SHA-3 and LMS
//! self-tests, and is admitted once they have passed; several threads using it first at once,
//! and others while that run is in progress, all wait for the one run; on-demand re-runs pass again while LMS stays usable. One test in
//! its own binary, as the self-test status is process-global.

mod lms_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_digest::sha2::sha256_self_test_status;
use bouncycastle_digest::sha3;
use bouncycastle_pqc::lms::{self_test, self_test_status};
use lms_fips_common::{assert_every_service_admitted, ungated, vectors, workers};
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn lms_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    let vectors = vectors();
    for vector in &vectors {
        ungated(vector);
    }
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha3::self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once, one for each service: one runs the self-test (the
    // KAT calls the functions below the gate, so the run does not wait on itself), the others
    // wait for it, and every service is given only after it has passed. Four more ask once they
    // have seen the run in progress. Should one of them not be scheduled until it is over, it is
    // admitted at once, and what is asserted holds all the same.
    let start = Barrier::new(4);
    let answered = AtomicBool::new(false);
    std::thread::scope(|s| {
        let v = &vectors[0];
        let first_use = |call: &(dyn Fn() -> bool + Sync)| {
            start.wait();
            let given = call();
            answered.store(true, Ordering::SeqCst);
            assert!(given);
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        };
        let during = |call: &(dyn Fn() -> bool + Sync)| {
            while self_test_status() == SelfTestStatus::NotRun && !answered.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            assert!(call());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        };
        s.spawn(move || during(&|| v.hss.verify(&v.msg, (), &v.hss_sig).is_ok()));
        s.spawn(move || during(&|| v.lms.verify(&v.msg, (), &v.lms_sig).is_ok()));
        s.spawn(move || during(&|| v.hss.create_verifier_for(&v.hss_sig, ()).is_ok()));
        s.spawn(move || during(&|| v.lms.create_verifier_for(&v.lms_sig, ()).is_ok()));
        s.spawn(move || first_use(&|| v.hss.verify(&v.msg, (), &v.hss_sig).is_ok()));
        s.spawn(move || first_use(&|| v.lms.verify(&v.msg, (), &v.lms_sig).is_ok()));
        s.spawn(move || first_use(&|| v.hss.create_verifier_for(&v.hss_sig, ()).is_ok()));
        s.spawn(move || first_use(&|| v.lms.create_verifier_for(&v.lms_sig, ()).is_ok()));
    });
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Passed);
    // Nothing else is run: LMS uses neither.
    #[cfg(not(bouncycastle_fips_integrity))]
    {
        use bouncycastle_digest::{hmac, sha2::sha512_self_test_status};
        assert_eq!(sha512_self_test_status(), SelfTestStatus::NotRun);
        assert_eq!(hmac::self_test_status(), SelfTestStatus::NotRun);
    }
    assert_eq!(error_state(), None);
    assert_every_service_admitted();

    // Verifiers made before an on-demand re-run still work after it.
    for vector in &vectors {
        let (mut hss, mut lms) = workers(vector);
        let (first, rest) = vector.msg.split_at(5);
        hss.do_update(first);
        lms.do_update(first);
        assert_eq!(self_test(), Ok(()));
        hss.do_update(rest);
        lms.do_update(rest);
        assert_eq!(hss.do_verify_final(), Ok(()));
        assert_eq!(lms.do_verify_final(), Ok(()));
    }

    // LMS stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..20 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..4 {
                assert_every_service_admitted();
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
