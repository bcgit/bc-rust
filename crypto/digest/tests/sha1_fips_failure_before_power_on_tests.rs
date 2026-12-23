//! With the `fips` feature: a module that entered the error state before SHA-1 was self-tested
//! never runs the SHA-1 self-test, neither when asked to nor on the first use of a hash, and
//! never makes a SHA-1 hash or an HMAC-SHA-1 key. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "sha1_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state,
};
use bouncycastle_digest::sha1::{self_test, self_test_status};
use fips_helpers::assert_every_sha1_hash_refused;

#[test]
fn power_on_in_the_error_state_refuses() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    enter_error_state(SelfTestedAlgorithm::TDES);
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    // First use does not run the self-test either. A suspended state from before cannot be made
    // here, and `from_suspended` is gated before it reads its input, so any bytes will do.
    assert_every_sha1_hash_refused([0; 96], SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA1, SelfTestStatus::Failed))
    );
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
}
