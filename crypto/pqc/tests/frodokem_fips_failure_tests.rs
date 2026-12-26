//! With the `fips` feature: a self-test failure after FrodoKEM has been used -- another
//! algorithm's, FrodoKEM having no self-test of its own to fail -- refuses every service of
//! `pqc::frodokem` and `pqc::frodokem_lowmemory` at the module-wide gate and stops the workers
//! that already exist. The keys still print. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "frodokem_fips_common/mod.rs"]
mod frodokem_fips_common;

use bouncycastle_core::fips::{
    SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use frodokem_fips_common::{
    assert_every_service_refused, assert_private_key_encoding_refused, assert_ungated_services_run,
    assert_workers_stopped, keys, workers,
};

#[test]
fn a_failure_stops_new_and_existing_frodokem_for_good() {
    let keys = keys();
    // Workers made while the module admits them.
    let made = workers(&keys);
    let (epk, esk) = frodokem_fips_common::expanded(&keys);
    let shown = format!(
        "{:?} {} {:?} {} {:?} {} {:?} {}",
        keys.sk, keys.sk, keys.pk, keys.pk, keys.low_sk, keys.low_sk, keys.low_pk, keys.low_pk
    );

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    {
        frodokem_fips_common::assert_expanding_refused(&keys, SelfTestStatus::Failed);
        frodokem_fips_common::assert_expanded_keys_refused(
            &epk,
            &esk,
            &keys.ct,
            SelfTestStatus::Failed,
        );
    }
    // A private key made before the failure is not written out.
    assert_private_key_encoding_refused(&keys);
    // The workers made before the failure give nothing more.
    assert_workers_stopped(&made, &keys.ct, SelfTestStatus::Failed);
    // Keys are still copied, compared and printed, and a public key encoded and decoded: none
    // runs FrodoKEM.
    assert_ungated_services_run(&keys);
    assert_eq!(
        format!(
            "{:?} {} {:?} {} {:?} {} {:?} {}",
            keys.sk, keys.sk, keys.pk, keys.pk, keys.low_sk, keys.low_sk, keys.low_pk, keys.low_pk
        ),
        shown
    );
}
