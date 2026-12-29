//! With the `fips` feature: the first derivation of the KDF Using KMAC runs the KBKDF self-test,
//! and the SHA-3 one at KMAC's gate, and goes ahead once they have passed. One test in its own
//! binary, as the self-test status is process-global.

#[path = "kbkdf_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_digest::sha3;
use bouncycastle_symmetric::kbkdf::self_test_status;
use fips_helpers::kmac;

#[test]
fn the_first_kmac_derivation_runs_the_kbkdf_self_test() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha3::self_test_status(), SelfTestStatus::NotRun);

    for (result, out) in kmac(40) {
        assert_eq!(result, Ok(40));
        assert_eq!(out.key_len(), 40);
        assert_eq!(self_test_status(), SelfTestStatus::Passed);
        assert_eq!(sha3::self_test_status(), SelfTestStatus::Passed);
    }
    assert_eq!(error_state(), None);
}
