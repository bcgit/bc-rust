//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's ECC CDH
//! `self_test` module check that a wrong answer fails the ECC CDH KAT and that a failed pair-wise
//! consistency test enters the error state -- refuses every ECC CDH service of the module, stops
//! the agreement workers that already exist, and cannot be left by re-running; ECC CDH outside
//! the module, on secp256k1 and the SM2 curve, is refused with it, by the module-wide gate. Its
//! own test binary, as the error state is process-global and permanent.

#[path = "eccdh_fips_common/mod.rs"]
mod eccdh_fips_common;

use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_core::traits::{KEMDecapsulator, KeyAgreement};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::x963kdf::X963KDF;
use bouncycastle_ec::eccdh::{self_test, self_test_status};
use eccdh_fips_common::{
    assert_every_service_refused, assert_outside_the_module_refused,
    assert_private_key_encoding_refused, p256_peer, p256_sk, panic_message,
};

#[test]
fn a_failure_stops_new_and_existing_eccdh_for_good() {
    assert_eq!(self_test(), Ok(()));
    let sk = p256_sk();
    let raw = AgreementKey::<RawSharedSecret, 32>::create_agreement(&sk, RawSharedSecret).unwrap();
    let kdf = X963KDF::<SHA256>::new();
    let params = KDFParams::new(&kdf, b"eccdh fips tests", KeyLen::<32>);
    let with_kdf = AgreementKey::<_, 32>::create_agreement(&sk, params).unwrap();
    let decapsulator = DecapsulatingKey::<(), 65, 32>::create_decapsulator(&sk, ()).unwrap();

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::ECC_CDH, SelfTestStatus::Failed))
    );
    assert_every_service_refused(SelfTestStatus::Failed);
    // A private key made before the failure is not written out.
    assert_private_key_encoding_refused();

    // The workers made before the failure produce nothing more, and leave the buffer zeroized.
    let stopped = |message: Option<String>, ss: &KeyMaterial<32>| {
        let message = message.expect("the worker panics");
        assert!(message.starts_with("ECC CDH cannot be used"), "{message}");
        assert!(message.contains("Triple-DES"), "{message}");
        assert_eq!(ss.key_len(), 0);
    };
    let mut ss = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    stopped(panic_message(|| raw.agree_out(&p256_peer(), &mut ss)), &ss);
    let mut ss = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    stopped(panic_message(|| with_kdf.agree_out(&p256_peer(), &mut ss)), &ss);

    // A DHKEM decapsulator made before the failure refuses through its `Result`, as the DHKEM
    // functions do: its Diffie-Hellman step is the ECC CDH primitive.
    let mut ss = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    let enc: [u8; 65] = PublicKey::encode(&p256_peer());
    assert_eq!(
        decapsulator.decaps_out(&enc, &mut ss),
        Err(KEMError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(ss.key_len(), 0);

    // ECC CDH outside the module is stopped with it.
    assert_outside_the_module_refused();
}
