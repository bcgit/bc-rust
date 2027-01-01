//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's LMS
//! `self_test` module check that a wrong answer fails the LMS KAT -- refuses every LMS and HSS
//! verification, stops the verifiers that already exist, and cannot be left by re-running. A
//! key is still decoded, encoded and printed. Its own test binary, as the error state is
//! process-global and permanent.

mod lms_fips_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_pqc::lms::{self_test, self_test_status};
use lms_fips_common::{assert_every_service_refused, panic_message, ungated, vectors, workers};

#[test]
fn a_failure_stops_new_and_existing_lms_for_good() {
    assert_eq!(self_test(), Ok(()));
    let vectors = vectors();
    let shown: Vec<String> = vectors.iter().map(ungated).collect();
    // Two of each verifier, made while the module admits them and given the whole message, so
    // that the finals would accept: one for an update, one for the final.
    let mut made: Vec<_> = vectors.iter().map(|v| (v, workers(v), workers(v))).collect();
    for (v, _, last) in &mut made {
        last.0.do_update(&v.msg);
        last.1.do_update(&v.msg);
    }

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::LMS, SelfTestStatus::Failed))
    );
    assert_every_service_refused(SelfTestStatus::Failed);
    // What computes nothing is as it was.
    assert_eq!(vectors.iter().map(ungated).collect::<Vec<_>>(), shown);

    // The verifiers made before the failure take no data, which only a panic can say, and it is
    // LMS's own check that stops them and not the hash's; their finals return the refusal.
    for (_, (mut hss, mut lms), last) in made {
        for message in
            [panic_message(|| hss.do_update(b"after")), panic_message(|| lms.do_update(b"after"))]
        {
            assert!(message.starts_with("LMS cannot be used"), "{message}");
            assert!(message.contains("Triple-DES"), "{message}");
        }
        let refused = Err(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed));
        assert_eq!(last.0.do_verify_final(), refused);
        assert_eq!(last.1.do_verify_final(), refused);
    }
}
