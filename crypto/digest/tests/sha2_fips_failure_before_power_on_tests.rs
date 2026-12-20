//! With the `fips` feature: a module that entered the error state before SHA-2 was self-tested
//! never runs the SHA-2 self-tests, neither when asked to nor on the first use of a hash, and
//! never makes a SHA-2 hash. Its own test binary, as the error state is process-global and
//! permanent.

#[path = "sha2_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_digest::sha2::{
    sha256_self_test, sha256_self_test_status, sha512_self_test, sha512_self_test_status,
};
use fips_helpers::{
    assert_every_sha256_family_hash_refused, assert_every_sha512_family_hash_refused,
};

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(sha256_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-tests either. A suspended state from before cannot be made
    // here, and `from_suspended` is gated before it reads its input, so any bytes will do.
    assert_every_sha256_family_hash_refused([0; 108], SelfTestStatus::Failed);
    assert_every_sha512_family_hash_refused([0; 204], SelfTestStatus::Failed);
    assert_eq!(
        sha256_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA256, SelfTestStatus::Failed))
    );
    assert_eq!(
        sha512_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA512, SelfTestStatus::Failed))
    );
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Failed);
}
