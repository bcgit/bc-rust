//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first use of a service that has no self-test of
//! its own runs the software integrity test, which fails, so that service is never made, and
//! neither is any other. AS03.07 (NIST SP 800-140, March 2020, Section 6.3) inhibits data output
//! "while performing ... pre-operational self-tests", whatever the service. Empty without the
//! `cfg`; run it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p
//! bouncycastle-digest --features fips --test integrity_fips_module_gate_tests`. Its own test
//! binary, as the error state is process-global.

#![cfg(bouncycastle_fips_integrity)]

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity::{self, module_gate, require_module_gate};
use bouncycastle_digest::sha1::{self, SHA1};
use bouncycastle_digest::sha2::sha512_self_test_status;
use bouncycastle_digest::sm3::SM3;
use module_gate_common::{Suspended, assert_no_service_is_made, panic_message};

#[test]
fn an_unwritten_slot_fails_before_any_service_without_a_self_test() {
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first SM3 hash runs the integrity test, which fails on the empty slot; the panic says
    // what to do about it.
    let message = panic_message(SM3::new);
    assert!(message.starts_with("SM3 cannot be used: "), "{message}");
    assert!(message.contains("--example install_integrity_hmac -- <program>"), "{message}");
    // The gate ran SHA-512's self-test and HMAC's first, and the integrity test recorded its
    // own failure.
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    // Nothing else is offered.
    assert_eq!(module_gate(), Err(SelfTestStatus::Failed));
    let message = panic_message(|| require_module_gate("a service"));
    assert!(message.contains("--example install_integrity_hmac -- <program>"), "{message}");
    assert_no_service_is_made(&Suspended::zeros());
    // SHA-1 has a self-test, and waits on the integrity test as SHA-2 does.
    assert_eq!(sha1::self_test_status(), SelfTestStatus::Failed);
    let message = panic_message(SHA1::new);
    assert!(message.starts_with("SHA-1 cannot be used: "), "{message}");
    assert!(message.contains("--example install_integrity_hmac -- <program>"), "{message}");
}
