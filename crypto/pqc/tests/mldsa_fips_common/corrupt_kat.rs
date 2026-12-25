//! The scenario of `mldsa_fips_corrupt_kat_tests` and `mldsa_lowmemory_fips_corrupt_kat_tests`,
//! over the binary's `form`.

use crate::form::{ALGORITHM, self_test, self_test_status};
use crate::mldsa_fips_common::{
    assert_every_service_refused, assert_private_key_encoding_refused, keys_made_without_a_gate,
};
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, error_state};
use bouncycastle_digest::sha3;

#[test]
fn the_first_use_of_mldsa_fails_the_self_test_and_stops_the_module() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first service asked for runs the self-test, whose signature differs from the
    // (corrupted) known answer; every later one is refused without running it again.
    let keys = keys_made_without_a_gate();
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(ALGORITHM));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(self_test(), Err(SelfTestError::NotPassed(ALGORITHM, SelfTestStatus::Failed)));

    // The module is in the error state: a key no longer encodes, and SHA-3, whose self-test
    // passed before ML-DSA's ran, reads Failed with every other algorithm.
    assert_private_key_encoding_refused(&keys.sk);
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Failed);
}
