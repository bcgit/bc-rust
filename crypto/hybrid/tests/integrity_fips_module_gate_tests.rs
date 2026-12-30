//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool
//! never wrote, as every test binary's is: the first use of a service of this crate runs the
//! software integrity test, which fails, so that service is never made, and neither is any
//! other. AS03.07 (NIST SP 800-140, March 2020, Section 6.3) inhibits data output "while
//! performing ... pre-operational self-tests", whatever the service. Empty without the `cfg`; run
//! it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-hybrid
//! --features fips --test integrity_fips_module_gate_tests`. Its own test binary, as the error
//! state is process-global.

#![cfg(bouncycastle_fips_integrity)]

mod module_gate_common;

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{SelfTestStatus, SelfTestedAlgorithm, error_state};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::integrity;
use bouncycastle_hybrid::x25519mlkem768::X25519MLKEM768PrivateKey;
use module_gate_common::assert_no_service_is_made;

#[test]
fn an_unwritten_slot_fails_before_any_service() {
    let sk = X25519MLKEM768PrivateKey::zeroized();
    assert_eq!(integrity::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // The making of a decapsulator reaches no ML-KEM or X25519, so it is this crate's own gate
    // that asks for ML-KEM's self-test, which runs the integrity test ahead of its known answers,
    // and that fails on the empty slot.
    assert_eq!(
        sk.create_decapsulator(RawSharedSecret).err(),
        Some(KEMError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(integrity::self_test_status(), SelfTestStatus::Failed);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));

    assert_no_service_is_made();
}
