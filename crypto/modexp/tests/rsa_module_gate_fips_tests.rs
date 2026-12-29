//! With the `fips` feature and no failure: every RSA service is made and used, with nothing run
//! first, which is what keeps the feature additive. The signatures, key generation, key-pair
//! validation, OAEP and RSASVE run the RSA self-test, and the module-wide gate that the rest are behind refuses only in the
//! error state, and, in a program built with `--cfg bouncycastle_fips_integrity`, when the software
//! integrity test fails. Its own test binary, as the module error state is process-global.

mod rsa_module_gate_common;

use bouncycastle_core::fips::error_state;
use rsa_module_gate_common::{generate_keys, make_every_service};

#[test]
fn every_service_works_with_the_feature_on() {
    assert_eq!(error_state(), None);
    let _made = make_every_service();
    generate_keys();
    assert_eq!(error_state(), None);
}
