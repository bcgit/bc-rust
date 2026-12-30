//! With the `fips` feature: the first use of any X25519MLKEM768 service runs ML-KEM's self-test,
//! which the combination rests on, whether or not that service gets as far as ML-KEM itself: the
//! making of a worker does not, and a private key never filled is refused after it.

mod x25519mlkem768_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_pqc::mlkem;
use x25519mlkem768_fips_common::each_service_is_the_first_use_of_mlkem;

#[test]
fn the_first_use_of_the_combination_runs_the_mlkem_self_test() {
    each_service_is_the_first_use_of_mlkem(|result, _| {
        if let Err(e) = result {
            assert!(!matches!(e, bouncycastle_core::errors::KEMError::SelfTestNotPassed(_)));
        }
        assert_eq!(mlkem::self_test_status(), SelfTestStatus::Passed);
        assert_eq!(error_state(), None);
    });
}
