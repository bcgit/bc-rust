//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is, with SHA-3 the first service asked for: the SHA-3
//! self-test asks the software integrity test before it runs, that test fails, and no SHA-3
//! hash is made. The SHA-3 self-test's own sponge has no gate, so this wait is all that holds
//! the SHA-3 family back. Empty without the `cfg`; run it with
//! `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-digest
//! --features fips --test integrity_fips_sha3_gate_tests`. Its own test binary, as the error
//! state is process-global: in `integrity_fips_unwritten_slot_tests` the module has failed
//! before SHA-3 is asked.

#![cfg(bouncycastle_fips_integrity)]

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha3::{self, SHA3_256, SHAKE128};

#[test]
fn the_sha3_gate_waits_on_the_integrity_test() {
    assert_eq!(sha3::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first SHA-3 hash runs the SHA-3 self-test, which asks the integrity test first; that
    // fails on the empty slot.
    assert!(std::panic::catch_unwind(SHA3_256::new).is_err(), "a hash was made");
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Failed);
    // Nor is any other function on the sponge.
    assert!(std::panic::catch_unwind(SHAKE128::new).is_err(), "a XOF was made");
}
