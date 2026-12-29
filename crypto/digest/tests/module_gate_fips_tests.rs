//! With the `fips` feature: the services with no self-test of their own are all available with
//! nothing having run a self-test, and using them runs none, since the module-wide gate has no
//! self-test to run; scrypt alone runs PBKDF2's, whose gate it passes. This is what keeps the feature additive for them (without
//! `--cfg bouncycastle_fips_integrity`, where the gate also runs the software integrity test).
//! One test in its own binary, as the statuses are process-global.

#![cfg(not(bouncycastle_fips_integrity))]

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_digest::integrity::{module_gate, require_module_gate};
use bouncycastle_digest::{
    concatkdf, hkdf, hmac, pbkdf2 as pbkdf2_module, sha1, sha2, sha3, x963kdf,
};
use module_gate_common::{make_every_service, make_workers, pbkdf2};

/// Every self-test status of the crate.
fn statuses() -> [SelfTestStatus; 9] {
    [
        sha2::sha256_self_test_status(),
        sha2::sha512_self_test_status(),
        sha1::self_test_status(),
        hmac::self_test_status(),
        sha3::self_test_status(),
        hkdf::self_test_status(),
        concatkdf::self_test_status(),
        x963kdf::self_test_status(),
        pbkdf2_module::self_test_status(),
    ]
}

#[test]
fn every_service_is_available_and_runs_no_self_test() {
    use SelfTestStatus::{NotRun, Passed};
    assert_eq!(statuses(), [NotRun; 9]);
    assert_eq!(module_gate(), Ok(()));
    require_module_gate("a service");
    assert_eq!(statuses(), [NotRun; 9]);

    // PBKDF2 over SM3 passes the module-wide gate alone.
    assert_eq!(pbkdf2::<bouncycastle_digest::sm3::SM3>().0, Ok(32));
    assert_eq!(statuses(), [NotRun; 9]);

    // Everything else: of the self-tests, only the ones scrypt runs through,
    // PBKDF2's, HMAC's and SHA-256's.
    let made = make_every_service();
    let _workers = make_workers(&made);
    assert_eq!(
        statuses(),
        [Passed, NotRun, NotRun, Passed, NotRun, NotRun, NotRun, NotRun, Passed]
    );
    assert_eq!(error_state(), None);
    assert_eq!(module_gate(), Ok(()));
}
