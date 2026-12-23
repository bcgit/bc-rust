//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is, with SHA-1 the first service asked for: the SHA-1
//! self-test passes, since it needs nothing of the software integrity test, and the SHA-1 gate
//! then asks that test, which fails, so no SHA-1 hash is made. Empty without the `cfg`; run it
//! with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-digest
//! --features fips --test integrity_fips_sha1_gate_tests`. Its own test binary, as the error
//! state is process-global: in `integrity_fips_module_gate_tests` the module has failed before
//! SHA-1 is asked, and the gate refuses for that without reaching its own wait.

#![cfg(bouncycastle_fips_integrity)]

use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha1::{self, SHA1};

#[test]
fn the_sha1_gate_waits_on_the_integrity_test_after_its_own_self_test() {
    // The self-test alone passes and leaves the integrity test not run.
    sha1::self_test().unwrap();
    assert_eq!(sha1::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The first SHA-1 hash asks the integrity test, which fails on the empty slot; the panic
    // says what to do about it.
    let Err(panic) = std::panic::catch_unwind(SHA1::new) else { panic!("a hash was made") };
    let message = panic.downcast_ref::<String>().unwrap();
    assert!(message.starts_with("SHA-1 cannot be used: "), "{message}");
    assert!(message.contains("--example install_integrity_hmac -- <program>"), "{message}");
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(sha1::self_test_status(), SelfTestStatus::Failed);
}
