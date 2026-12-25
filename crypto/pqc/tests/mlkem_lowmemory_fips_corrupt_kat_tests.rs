//! A real known-answer mismatch, through a gate, in one process: in a build with `--cfg
//! 'bouncycastle_fips_corrupt_kat="mlkem_lowmemory"'` the compiled-in shared secret of the
//! encapsulation is wrong, so the first use of `pqc::mlkem_lowmemory` runs its self-test, which
//! fails on the comparison itself. Nothing here calls `enter_error_state` or a self-test: the gate
//! does. Empty without that `cfg`; run it with `RUSTFLAGS='--cfg
//! bouncycastle_fips_corrupt_kat="mlkem_lowmemory"' cargo test -p bouncycastle-pqc --features fips
//! --test mlkem_lowmemory_fips_corrupt_kat_tests`. Its own test binary, as the error state is
//! process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "mlkem_lowmemory")]

#[path = "mlkem_lowmemory_fips_common/mod.rs"]
mod mlkem_lowmemory_fips_common;

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_pqc::mlkem_lowmemory::{self_test, self_test_status};
use mlkem_lowmemory_fips_common::{
    assert_every_service_refused, assert_private_key_encoding_refused, keys_made_without_a_gate,
};

#[test]
fn the_first_use_of_mlkem_fails_the_self_test_and_stops_the_module() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);
    let keys = keys_made_without_a_gate();

    // The first service asked for runs the self-test, whose encapsulation's shared secret
    // differs from the (corrupted) known answer; every later one is refused without running it
    // again.
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::MLKEMLowMemory));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::MLKEMLowMemory, SelfTestStatus::Failed))
    );

    // The module is in the error state: a key no longer encodes, and SHA-3, whose self-test
    // passed before ML-KEM's ran, reads Failed with every other algorithm.
    assert_private_key_encoding_refused(&keys.sk);
    assert_eq!(bouncycastle_digest::sha3::self_test_status(), SelfTestStatus::Failed);
}
