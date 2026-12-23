//! With the `fips` feature and no failure: the services of this crate that have no self-test of
//! their own are made and used with no self-test run and none started, which is what keeps the
//! feature additive for them. The module-wide gate they are behind refuses only in the error
//! state, and, in a program built with `--cfg bouncycastle_fips_integrity`, when the software
//! integrity test fails. Its own test binary, as the self-test statuses are process-global.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_symmetric::{aes, ascon, tdes};
use module_gate_common::{assert_every_stateless_service_runs, make_every_service, make_workers};

#[test]
fn services_with_no_self_test_run_no_self_test() {
    let made = make_every_service();
    let _workers = make_workers(&made);
    assert_eq!(error_state(), None);
    // SM4, ARIA, Camellia, two-key TDEA, ChaCha20, Poly1305 and the toy cipher's mode started
    // nothing: not the AES self-test, though their modes are AES's, nor three-key TDEA's.
    assert_eq!(aes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(tdes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ascon::hash_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ascon::aead_self_test_status(), SelfTestStatus::NotRun);

    // The KDFs run their PRF's self-test, as before, and TSS1 none.
    assert_every_stateless_service_runs();
    assert_eq!(aes::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(tdes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);
}
