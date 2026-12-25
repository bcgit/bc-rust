//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool never
//! wrote, as every test binary's is: writing a private key out as the first use of the module runs
//! the software integrity test, which fails, so nothing is written; and no service of
//! `pqc::mlkem_lowmemory` is given after it, nor is its self-test run. Empty without the `cfg`; run
//! it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-pqc --features
//! fips --test mlkem_lowmemory_integrity_fips_gate_tests`. Its own test binary, as the error state
//! is process-global.

#![cfg(bouncycastle_fips_integrity)]

#[path = "mlkem_lowmemory_fips_common/mod.rs"]
mod mlkem_lowmemory_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_digest::integrity;
use mlkem_lowmemory_fips_common::{
    REFUSED, assert_every_service_refused, keys_made_without_a_gate, panic_message,
};

#[test]
fn an_unwritten_slot_fails_before_any_mlkem_service() {
    let keys = keys_made_without_a_gate();
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first encoding runs the integrity test, which fails on the empty slot.
    let refused = format!("{REFUSED}{}", integrity::FAILURE_HELP);
    assert_eq!(panic_message(|| keys.sk.encode()), refused);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    // Nothing else is offered, and the ML-KEM self-test never passed.
    assert_every_service_refused(&keys, SelfTestStatus::Failed);
    assert_eq!(bouncycastle_pqc::mlkem_lowmemory::self_test_status(), SelfTestStatus::Failed);
}
