//! The scenario of `mldsa_integrity_fips_gate_tests` and
//! `mldsa_lowmemory_integrity_fips_gate_tests`, over the binary's `form`.

use crate::form::{ALGORITHM, REFUSED, SK_LEN, self_test, self_test_status};
use crate::mldsa_fips_common::{
    assert_every_service_refused, keys_made_without_a_gate, panic_message,
};
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_digest::integrity;

#[test]
fn an_unwritten_slot_fails_before_any_mldsa_service() {
    let keys = keys_made_without_a_gate();
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first encoding runs the integrity test, which fails on the empty slot.
    let refused = format!("{REFUSED}{}", integrity::FAILURE_HELP);
    assert_eq!(panic_message(|| PrivateKey::<SK_LEN>::encode(&keys.sk)), refused);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    // Nothing else is offered, and the ML-DSA self-test never passed.
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(self_test(), Err(SelfTestError::NotPassed(ALGORITHM, SelfTestStatus::Failed)));
}
