//! A failure of ML-KEM's self-test at the first use of X25519MLKEM768: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="mlkem"'` a compiled-in answer of that self-test is
//! wrong, so every service of the combination refuses, with nothing drawn from its RNG, no
//! output, and the module in the error state. Empty without that `cfg`; run it with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="mlkem"' cargo test -p bouncycastle-hybrid
//! --features fips --test x25519mlkem768_fips_corrupt_kat_tests`.

#![cfg(bouncycastle_fips_corrupt_kat = "mlkem")]

mod x25519mlkem768_fips_common;

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use x25519mlkem768_fips_common::each_service_is_the_first_use_of_mlkem;

#[test]
fn a_failed_mlkem_self_test_stops_the_combination_before_anything_is_drawn() {
    each_service_is_the_first_use_of_mlkem(|result, drew| {
        assert_eq!(result, Err(KEMError::SelfTestNotPassed(SelfTestStatus::Failed)));
        assert!(!drew, "the RNG was drawn from");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::MLKEM));
    });
}
