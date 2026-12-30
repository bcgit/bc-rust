//! With the `fips` feature and no failure: X25519MLKEM768, Composite ML-DSA and HPKE are made and
//! used, with nothing run first, which is what keeps the feature additive. The module-wide gate
//! they are behind refuses only in the error state, and, in a program built with `--cfg
//! bouncycastle_fips_integrity`, when the software integrity test fails. Its own test binary, as
//! the module error state is process-global.

mod module_gate_common;

use bouncycastle_core::fips::error_state;
use module_gate_common::make_every_service;

#[test]
fn every_service_works_with_the_feature_on() {
    assert_eq!(error_state(), None);
    let _made = make_every_service();
    assert_eq!(error_state(), None);
}
