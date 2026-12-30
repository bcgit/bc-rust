//! With the `fips` feature, in a process whose `BC_AES_ENGINE` names no AES engine: every CTR_DRBG
//! constructor panics with the reason, and runs no self-test and does not enter the error state,
//! as an AES key constructor does not, so that the rest of the module stays available. The variable
//! is read once in a process, so the test runs this binary again as a child with it set.

#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_rng::ctr_drbg_self_test_status;
use bouncycastle_symmetric::aes;
use fips_helpers::{assert_every_constructor_admitted, assert_every_ctr_drbg_constructor_refused};
use std::process::Command;

const VARIABLE: &str = "BC_AES_ENGINE";
const VALUE: &str = "no-such-engine";

#[test]
fn an_unusable_engine_refuses_every_ctr_drbg_and_nothing_else() {
    if std::env::var(VARIABLE).as_deref() != Ok(VALUE) {
        let output = Command::new(std::env::current_exe().expect("this test binary"))
            .env(VARIABLE, VALUE)
            .output()
            .expect("the child runs");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        return;
    }
    let refusal = aes::engine_refusal().expect("no engine has that name");
    for message in assert_every_ctr_drbg_constructor_refused() {
        assert_eq!(message, format!("CTR_DRBG cannot be used: {refusal}"));
    }
    assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(aes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);
    assert_every_constructor_admitted();
}
