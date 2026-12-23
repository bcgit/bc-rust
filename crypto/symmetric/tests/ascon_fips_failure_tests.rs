//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `ascon::self_test` check
//! that a wrong answer fails the Ascon KATs -- puts the module in the error state, which refuses
//! every new Ascon hash, XOF and key (by a panic, or through the `Result` of the functions that
//! return one, `from_suspended` included), stops the hashes, XOFs and AEAD workers that already exist,
//! and cannot be left by re-running. Its own test binary, as the error state is process-global
//! and permanent.

#[path = "ascon_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::{SuspendableError, SymmetricCipherError};
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, Hash, Suspendable, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor, XOF, XOFSqueezer,
};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_symmetric::ascon::{
    AsconAEAD128Key, AsconCXOF128, AsconHash256, AsconXOF128, aead_self_test,
    aead_self_test_status, hash_self_test, hash_self_test_status,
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
    let xof = AsconXOF128::new();
    let mut cxof = AsconCXOF128::new();
    cxof.do_update(b"ab");
    let mut squeezer = cxof.clone().into_squeezer();
    let _ = squeezer.do_output(1);
    let key = key().unwrap();
    let mut enc = key.create_encryptor_nonce(&[1; 16]);
    let enc_final = key.create_encryptor_nonce(&[2; 16]);
    let mut dec = key.create_decryptor(&[3; 16]);
    let dec_final = key.create_decryptor(&[4; 16]);
    // Three bytes, fewer than a tag: its final has no tag to check.
    let mut dec_short = key.create_decryptor(&[5; 16]);
    assert_eq!(dec_short.do_decrypt_out(&[0x70u8; 3], &mut [0u8; 3]), Ok(0));
    let mut dec_inplace = key.create_decryptor(&[6; 16]);

    enter_error_state(SelfTestedAlgorithm::AES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(hash_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(aead_self_test_status(), SelfTestStatus::Failed);
    assert_every_ascon_hash_object_refused();
    assert_every_aead_key_refused(SelfTestStatus::Failed);
    // Nor is a key drawn: the gate answers before the RNG is asked.
    assert_eq!(
        AsconAEAD128Key::generate(&mut FailingRNG).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // A state suspended before the failure is not resumed, and the refusal is an error, not a
    // panic: `from_suspended` returns a `Result` and makes a worker.
    assert_eq!(
        AsconXOF128::from_suspended(suspended).err(),
        Some(SuspendableError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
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
    // A data call has written nothing of its input to its output.
    let mut out = [0xEEu8; 20];
    assert!(panics(|| enc.do_encrypt_out(b"abc", &mut out)));
    assert_eq!(out, [0xEE; 20]);
    assert!(panics(|| enc_final.do_encrypt_final_detached_out(&mut [0u8; 16])));
    assert!(panics(|| dec.do_decrypt_out(&[0x70u8; 20], &mut out)));
    assert_eq!(out, [0xEE; 20]);
    assert!(panics(|| dec_final.do_decrypt_final_detached_out(&[0u8; 16], &mut [0u8; 16])));
    // A final whose tag is too short to check asks first too, and is not answered with
    // `DecryptionFailed`; nor is an in-place call that would only hold its bytes back.
    assert!(panics(|| dec_short.do_decrypt_final_out(&mut [0u8; 16])));
    assert!(panics(|| dec_inplace.do_decrypt_inplace(&mut [0x70u8; 3])));

    // The key made before the failure makes no worker, draws no nonce (the RNG is not asked)
    // and runs no one-shot, a buffer too short for its answer included.
    assert!(panics(|| key.create_encryptor(&mut FailingRNG)));
    assert!(panics(|| key.create_encryptor_nonce(&[7; 16])));
    assert!(panics(|| key.create_decryptor(&[7; 16])));
    assert!(panics(|| key.encrypt_out(&mut FailingRNG, b"", b"", &mut [])));
    assert!(panics(|| key.encrypt_nonce_out(&[7; 16], b"", b"", &mut [])));
    assert!(panics(|| key.decrypt_out(&[7; 16], b"", &[0u8; 40], &mut [])));
    assert!(panics(|| key.encrypt_detached_inplace(&mut FailingRNG, b"", &mut [])));
    // Nor do the hashes and XOFs made before it answer for their arguments.
    assert!(panics(|| held.clone().do_final_partial_bits(0, 9)));
    assert!(panics(|| held.clone().do_final_partial_bits_out(0, 3, &mut [])));
    assert!(panics(|| xof.clone().into_squeezer_partial_bits(0, 9)));
    assert!(panics(|| cxof.clone().into_squeezer_partial_bits(0, 9)));
    assert!(panics(|| cxof.clone().with_customization(&[0u8; 257])));
}
