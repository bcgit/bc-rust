//! A self-test the software integrity test runs first, failing: in a build with
//! `--cfg bouncycastle_fips_integrity` and `--cfg 'bouncycastle_fips_corrupt_kat="sha512"'` the
//! first SHA-256 hash passes SHA-256's self-test and starts the integrity test, which runs
//! SHA-512's, whose compiled-in digest is wrong. The hash is refused for the SHA-512 self-test,
//! which the panic names, and not for the integrity test, which never ran. Empty without both
//! `cfg`s; run it with `RUSTFLAGS='--cfg bouncycastle_fips_integrity --cfg
//! bouncycastle_fips_corrupt_kat="sha512"' cargo test -p bouncycastle-digest --features fips
//! --test integrity_fips_corrupt_kat_tests`. Its own test binary, as the error state is
//! process-global and permanent.

#![cfg(all(bouncycastle_fips_integrity, bouncycastle_fips_corrupt_kat = "sha512"))]

use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_digest::integrity;
use bouncycastle_digest::sha2::{SHA256, sha512_self_test, sha512_self_test_status};

#[test]
fn the_first_sha256_hash_is_refused_for_the_sha512_self_test() {
    assert_eq!(error_state(), None);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);

    let Err(panic) = std::panic::catch_unwind(SHA256::default) else { panic!("a hash was made") };
    let message = panic.downcast_ref::<String>().unwrap();
    assert_eq!(
        message,
        "SHA-2 cannot be used: the module is in the FIPS 140-3 error state since the SHA-512 \
         self-test failed"
    );
    assert!(!message.contains(integrity::FAILURE_HELP), "{message}");

    // The failure is SHA-512's own, and the integrity test's check was never reached.
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SHA512));
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(
        sha512_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA512, SelfTestStatus::Failed))
    );
}
