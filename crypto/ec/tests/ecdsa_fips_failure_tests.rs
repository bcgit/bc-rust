//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's ECDSA
//! `self_test` module check that a wrong answer fails the ECDSA KAT and that a failed pair-wise
//! consistency test enters the error state -- refuses every ECDSA service of the module, key
//! generation and the public key under a hash outside it included, stops the signers and
//! verifiers that already exist, and cannot be left by re-running; signing and verifying outside
//! the module, over RIPEMD-160 and SM3, are refused with them, by the module-wide gate. Its own
//! test binary, as the error state is process-global and permanent.

#[path = "ecdsa_fips_common/mod.rs"]
mod ecdsa_fips_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::signature_key::{DeterministicSigningKey, SigningKey, VerifyingKey};
use bouncycastle_core::traits::{PrivateKey, SignatureSigner, SignatureVerifier};
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sm3::SM3;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, self_test, self_test_status};
use ecdsa_fips_common::{
    assert_every_service_refused, assert_outside_the_module_refused,
    assert_private_key_encoding_refused, p256_pk, p256_sk, panic_message, rng, sha1_services,
};

#[test]
fn a_failure_stops_new_and_existing_ecdsa_for_good() {
    assert_eq!(self_test(), Ok(()));
    let (sk, pk) = (p256_sk(), p256_pk());
    let mut signer = SigningKey::<_, 64>::create_signer(&sk, (), &mut rng()).unwrap();
    let mut det = DeterministicSigningKey::<_, 64>::create_signer_deterministic(&sk, ()).unwrap();
    let mut verifier = VerifyingKey::<_, 64>::create_verifier(&pk, ()).unwrap();
    let signer2 = SigningKey::<_, 64>::create_signer(&sk, (), &mut rng()).unwrap();
    let det2 = DeterministicSigningKey::<_, 64>::create_signer_deterministic(&sk, ()).unwrap();
    let verifier2 = VerifyingKey::<_, 64>::create_verifier(&pk, ()).unwrap();

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ECDSA, SelfTestStatus::Failed))
    );
    assert_every_service_refused(SelfTestStatus::Failed);
    // ECDSA with SHA-1 is gated too.
    let refused = || Err(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(sha1_services(), [refused(), refused()]);
    // A signer under another hash is gated on the hash it signs with, not the key's: a key
    // typed over RIPEMD-160 is refused a SHA-256 signer by the ECDSA gate, and a SHA-256 key an
    // SM3 one by the module-wide gate.
    let outside = ECDSAPrivateKey::<P256, RIPEMD160>::from_bytes(&[0x11; 32]).unwrap();
    assert_eq!(outside.create_signer_with_hash::<SHA256>(&mut rng()).map(|_| ()), refused());
    assert_eq!(sk.create_signer_with_hash::<SM3>(&mut rng()).map(|_| ()), refused());
    // A private key made before the failure is not written out.
    assert_private_key_encoding_refused();

    // The workers made before the failure take no data and produce nothing more, and it is
    // ECDSA's own check that stops them, before the hash's.
    let stopped = |message: Option<String>| {
        let message = message.expect("the worker panics");
        assert!(message.starts_with("ECDSA cannot be used"), "{message}");
        assert!(message.contains("Triple-DES"), "{message}");
    };
    stopped(panic_message(|| signer.do_update(b"after")));
    stopped(panic_message(|| det.do_update(b"after")));
    stopped(panic_message(|| verifier.do_update(b"after")));
    stopped(panic_message(|| signer2.do_final()));
    stopped(panic_message(|| det2.do_final()));
    stopped(panic_message(|| verifier2.do_verify_final(&[1u8; 64])));

    // Signing and verifying outside the module are stopped with them.
    assert_outside_the_module_refused();
}
