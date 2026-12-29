//! With the `fips` feature and no failure: the services of this crate that have no self-test of
//! their own are made and used with no self-test run and none started, which is what keeps the
//! feature additive for them. The one exception is GCM and GMAC over a cipher other than AES
//! in a process on the hardware AES engine: their GHASH runs on the CPU's instructions, which
//! the AES self-test tests, so the first such key runs it. The module-wide gate they are behind refuses only in the error
//! state, and, in a program built with `--cfg bouncycastle_fips_integrity`, when the software
//! integrity test fails. Its own test binary, as the self-test statuses are process-global.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_digest::sha3;
use bouncycastle_symmetric::{aes, ascon, kbkdf, tdes};
use module_gate_common::{assert_every_stateless_service_runs, make_every_service, make_workers};

#[test]
fn services_with_no_self_test_run_no_self_test() {
    let made = make_every_service();
    let _workers = make_workers(&made);
    assert_eq!(error_state(), None);
    // SM4, ARIA, Camellia, two-key TDEA, ChaCha20, Poly1305 and the toy cipher's mode started
    // nothing of their own, nor three-key TDEA's self-test; the AES self-test has run only
    // where their GCM takes its GHASH from the hardware engine.
    let ghash_tested = if aes::HARDWARE_TIERS.contains(&aes::engine_name()) {
        SelfTestStatus::Passed
    } else {
        SelfTestStatus::NotRun
    };
    assert_eq!(aes::self_test_status(), ghash_tested);
    assert_eq!(tdes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ascon::hash_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ascon::aead_self_test_status(), SelfTestStatus::NotRun);

    // The KDF Using KMAC runs SHA-3's self-test, the KDFs over HMAC-SM3 and TSS1 none.
    assert_eq!(sha3::self_test_status(), SelfTestStatus::NotRun);
    assert_every_stateless_service_runs();
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(kbkdf::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(aes::self_test_status(), ghash_tested);
    assert_eq!(tdes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);
}
