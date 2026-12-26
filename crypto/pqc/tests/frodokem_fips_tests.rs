//! With the `fips` feature and no failure: every service of `pqc::frodokem` and
//! `pqc::frodokem_lowmemory` is given. FrodoKEM has no self-test of its own; the module-wide
//! gate it is behind refuses only in the error state and, in a program built with `--cfg
//! bouncycastle_fips_integrity`, when the software integrity test fails. Its own test binary,
//! as the self-test statuses are process-global.

#[path = "frodokem_fips_common/mod.rs"]
mod frodokem_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use frodokem_fips_common::{
    assert_every_service_admitted, assert_private_key_encoding_admitted, keys,
};

#[test]
fn every_frodokem_service_is_given() {
    assert_every_service_admitted();
    assert_private_key_encoding_admitted(&keys());
    assert_eq!(error_state(), None);
    // FrodoKEM runs SHAKE, whose gate ran the SHA-3 self-test at the first use.
    assert_eq!(bouncycastle_digest::sha3::self_test_status(), SelfTestStatus::Passed);
}
