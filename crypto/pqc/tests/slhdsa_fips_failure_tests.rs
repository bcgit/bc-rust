//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in the crate's SLH-DSA
//! `self_test` module check that a wrong answer fails the SLH-DSA KAT and that a failed pair-wise
//! consistency test enters the error state -- refuses every SLH-DSA and HashSLH-DSA service of
//! the module, stops the signers and verifiers that already exist, and cannot be left by
//! re-running. A private key of the crate still prints. Its own test binary, as the error state is process-global and permanent.

#[path = "slhdsa_fips_common/mod.rs"]
mod slhdsa_fips_common;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial256, KeyMaterial512, KeyType};
use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_pqc::slhdsa::{
    SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHA2_128fPublicKey, self_test, self_test_status,
};
use slhdsa_fips_common::{
    SIG_LEN, Sig, assert_every_service_refused, assert_private_key_encoding_refused,
    assert_workers_stopped, pk, sk, workers,
};
use std::sync::OnceLock;

#[test]
fn a_failure_stops_new_and_existing_slhdsa_for_good() {
    assert_eq!(self_test(), Ok(()));
    static KEYS: OnceLock<(SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHA2_128fPublicKey, Box<Sig>)> =
        OnceLock::new();
    let (sk, pk, sig) = KEYS.get_or_init(|| {
        let mut sig = Box::new([0u8; SIG_LEN]);
        sk().sign_deterministic_out(b"message", &[], &mut sig).unwrap();
        (sk(), pk(), sig)
    });
    // Two of each worker, made while the module admits them: one for the update, one for the
    // final.
    let made = std::sync::Mutex::new(vec![workers(sk, pk, sig), workers(sk, pk, sig)]);
    // Keys of the crate's other algorithms, and what each shows of itself.
    let seed = KeyMaterial512::from_bytes_as_type(&[0x5a; 64], KeyType::Seed).unwrap();
    let (_, mlkem_sk) = MLKEM768PrivateKey::from_seed(&seed).unwrap();
    let seed = KeyMaterial256::from_bytes_as_type(&[0x5a; 32], KeyType::Seed).unwrap();
    let (_, mldsa_sk) = MLDSA65PrivateKey::from_seed(&seed).unwrap();
    let shown =
        [format!("{sk:?}"), format!("{sk}"), format!("{mlkem_sk:?}"), format!("{mldsa_sk:?}")];
    assert!(shown.iter().all(|s| !s.ends_with("(no key)")), "{shown:?}");

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_service_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SLHDSA, SelfTestStatus::Failed))
    );
    assert_every_service_refused(SelfTestStatus::Failed);
    // A private key made before the failure is not written out.
    assert_private_key_encoding_refused();
    // It is still printed, as is a key of the crate's other algorithms: `Debug` and `Display`
    // run no hash and ask no gate.
    assert_eq!(
        [format!("{sk:?}"), format!("{sk}"), format!("{mlkem_sk:?}"), format!("{mldsa_sk:?}")],
        shown
    );
    assert_eq!(format!("{mlkem_sk}"), shown[2]);
    assert_eq!(format!("{mldsa_sk}"), shown[3]);
    // The workers made before the failure take no data and produce nothing more.
    assert_workers_stopped(|| made.lock().unwrap().pop().unwrap(), "Triple-DES");
}
