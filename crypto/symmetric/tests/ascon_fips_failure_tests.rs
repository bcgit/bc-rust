//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `ascon::self_test` check
//! that a wrong answer fails the Ascon KATs -- puts the module in the error state, which refuses
//! every new Ascon hash, XOF and key, stops the hashes, XOFs and AEAD workers that already exist,
//! and cannot be left by re-running. Its own test binary, as the error state is process-global
//! and permanent.

#[path = "ascon_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::symmetric_key::{AEADDecryptionKey, AEADEncryptionKey};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Hash, Suspendable, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor, XOF, XOFSqueezer,
};
use bouncycastle_symmetric::ascon::{
    AsconCXOF128, AsconHash256, AsconXOF128, aead_self_test, aead_self_test_status, hash_self_test,
    hash_self_test_status,
};
use fips_helpers::{
    assert_every_aead_key_refused, assert_every_ascon_hash_object_refused, key, panics,
};

#[test]
fn a_failure_stops_new_and_existing_objects_for_good() {
    assert_eq!(hash_self_test(), Ok(()));
    assert_eq!(aead_self_test(), Ok(()));
    let suspended = AsconXOF128::new().suspend();
    let mut held = AsconHash256::new();
    held.do_update(b"ab");
    let (copy, partial) = (held.clone(), held.clone());
    let mut cxof = AsconCXOF128::new();
    cxof.do_update(b"ab");
    let mut squeezer = cxof.clone().into_squeezer();
    let _ = squeezer.do_output(1);
    let key = key().unwrap();
    let mut enc = key.create_encryptor_nonce(&[1; 16]);
    let enc_final = key.create_encryptor_nonce(&[2; 16]);
    let mut dec = key.create_decryptor(&[3; 16]);
    let dec_final = key.create_decryptor(&[4; 16]);

    enter_error_state(SelfTestedAlgorithm::AES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(hash_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(aead_self_test_status(), SelfTestStatus::Failed);
    assert_every_ascon_hash_object_refused();
    assert_every_aead_key_refused(SelfTestStatus::Failed);
    assert!(panics(|| AsconXOF128::from_suspended(suspended)));
    // A re-run does not run and cannot clear it.
    assert_eq!(
        hash_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::AsconHash, SelfTestStatus::Failed))
    );
    assert_eq!(
        aead_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::AsconAEAD, SelfTestStatus::Failed))
    );
    assert_every_ascon_hash_object_refused();
    assert_every_aead_key_refused(SelfTestStatus::Failed);

    // The objects made before the failure produce nothing more: an update, a final, a suspend
    // and a squeeze each panic.
    assert!(panics(|| held.do_update(b"c")));
    assert!(panics(|| copy.clone().do_final()));
    assert!(panics(|| copy.suspend()));
    assert!(panics(|| partial.do_final_partial_bits(0, 0)));
    assert!(panics(|| cxof.clone().into_squeezer()));
    assert!(panics(|| squeezer.do_output(1)));
    // Nor do the AEAD workers: the associated data, the message, and the finals, even with no new
    // data before them.
    assert!(panics(|| enc.do_update_aad(b"ad")));
    assert!(panics(|| enc.do_encrypt_out(b"x", &mut [0u8; 1])));
    assert!(panics(|| enc_final.do_encrypt_final_detached_out(&mut [0u8; 16])));
    assert!(panics(|| dec.do_decrypt_out(&[0u8; 20], &mut [0u8; 20])));
    assert!(panics(|| dec_final.do_decrypt_final_detached_out(&[0u8; 16], &mut [0u8; 16])));
}
