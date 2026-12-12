//! ECC CDH over the SM2 curve: the shared behavioural suite in `eccdh_common`, instantiated for
//! the curve. It has no KDF pairing, so `kdf_variants` is not run.

#[path = "eccdh_eccdh_common/mod.rs"]
mod eccdh_common;

use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_ec::CurveSM2;

#[test]
fn framework_and_metadata() {
    eccdh_common::framework_and_metadata::<CurveSM2, 65, 32, 32>(
        "ECC-CDH-curveSM2",
        SecurityStrength::_128bit,
    );
}

#[test]
fn key_loading() {
    eccdh_common::key_loading::<CurveSM2, 65, 32>();
}

#[test]
fn rng_rules() {
    eccdh_common::rng_rules::<CurveSM2, 65>(SecurityStrength::_128bit, SecurityStrength::_112bit);
}

#[test]
fn keygen_out() {
    eccdh_common::keygen_out_raw::<CurveSM2, 65, 32, 32>(SecurityStrength::_112bit);
}
