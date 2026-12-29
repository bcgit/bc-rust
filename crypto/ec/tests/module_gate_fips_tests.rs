//! With the `fips` feature and no failure: the services of this crate that have no self-test of
//! their own are made and used with no self-test of this crate run and none started, which is
//! what keeps the feature additive for them. The module-wide gate they are behind refuses only
//! in the error state, and, in a program built with `--cfg bouncycastle_fips_integrity`, when
//! the software integrity test fails. Its own test binary, as the self-test statuses are
//! process-global.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_ec::{eccdh, ecdsa, ed448, ed25519};
use module_gate_common::{assert_every_curve_multiplies, make_every_service};

#[test]
fn services_with_no_self_test_run_no_self_test() {
    let _made = make_every_service();
    assert_every_curve_multiplies();
    assert_eq!(error_state(), None);
    // X25519, X448, SM2, ECDSA over SM3 and RIPEMD-160, ECC CDH on secp256k1 and the SM2
    // curve, and the multipliers of the curves ECDSA and ECC CDH are tested on, started none of
    // the self-tests.
    assert_eq!(ecdsa::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(eccdh::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ed25519::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ed448::self_test_status(), SelfTestStatus::NotRun);
}
