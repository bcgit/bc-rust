//! Power-on with the software integrity test (`--cfg bouncycastle_fips_integrity`), in a test
//! binary: its slot is empty, since the post-link tool never ran on it, so the test fails closed
//! after the SHA-1, SHA-2 and HMAC-SHA-512 self-tests and before the remaining ones, and the module is
//! in the error state for good. Empty without the `cfg`; with it, the other test binaries of
//! this crate fail the same way, so run this one alone:
//!
//! ```text
//! RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-fips \
//!     --test integrity_unwritten_slot_tests
//! ```

#![cfg(bouncycastle_fips_integrity)]

use bouncycastle_core::errors::{KeyAgreementError, SignatureError};
use bouncycastle_core::fips::error_state;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sm3::SM3;
use bouncycastle_ec::ed448::Ed448PrivateKey;
use bouncycastle_ec::ed25519::Ed25519PrivateKey;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestError, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests,
    pre_operational_self_tests, run_self_tests, self_test_status,
};

#[test]
fn an_empty_slot_fails_power_on_for_good() {
    assert_eq!(self_test_status(SelfTestedAlgorithm::SoftwareIntegrity), SelfTestStatus::NotRun);
    assert_eq!(
        power_on_self_tests(),
        Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::SoftwareIntegrity))
    );
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    for algorithm in SELF_TESTED {
        assert_eq!(self_test_status(*algorithm), SelfTestStatus::Failed, "{algorithm:?}");
    }
    let expected = Err(SelfTestError::NotPassed(
        SelfTestedAlgorithm::SoftwareIntegrity,
        SelfTestStatus::Failed,
    ));
    assert_eq!(power_on_self_tests(), expected);
    assert_eq!(pre_operational_self_tests(), expected);
    assert_eq!(run_self_tests(), expected);

    // Nor does a service with no self-test run, behind the module-wide gate, nor Ed25519 or
    // Ed448, whose own self-tests wait for the integrity test.
    assert!(std::panic::catch_unwind(SM3::new).is_err());
    let mut rng = FixedSeedRNG::new([0x5a; 64]);
    rng.set_security_strength(SecurityStrength::_256bit);
    assert_eq!(
        Ed25519PrivateKey::generate(&mut rng).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        Ed448PrivateKey::generate(&mut rng).err(),
        Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        X25519PrivateKey::generate(&mut rng).err(),
        Some(KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
}
