//! With the `fips` feature: a module that entered the error state before any service of
//! `pqc::frodokem` or `pqc::frodokem_lowmemory` was used gives none of them, and runs no hash
//! on the way to refusing. Its own test binary, as the error state is process-global and
//! permanent.

#[path = "frodokem_fips_common/mod.rs"]
mod frodokem_fips_common;

use bouncycastle_core::fips::{
    SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use frodokem_fips_common::{
    assert_every_service_refused, assert_private_key_encoding_refused, assert_ungated_services_run,
    keys_made_without_a_gate,
};

#[test]
fn power_on_in_the_error_state_gives_no_frodokem_service() {
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));

    let keys = keys_made_without_a_gate();
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    frodokem_fips_common::assert_expanding_refused(&keys, SelfTestStatus::Failed);
    assert_private_key_encoding_refused(&keys);
    assert_ungated_services_run(&keys);
}
