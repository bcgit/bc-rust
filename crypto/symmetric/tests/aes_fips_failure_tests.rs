//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit test in `aes::self_test` forces an
//! AES known-answer mismatch -- puts the module in the error state, which refuses every new AES
//! key, stops the keys and workers that already exist, and cannot be left by re-running. Its own
//! test binary, as the error state is process-global and permanent.

#[path = "aes_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADEncryptionKey, FromKeyMaterial, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{
    AEADCipherEncryptor, StreamCipherEncryptor, SymmetricCipherEncryptor,
};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_symmetric::aes::{
    AES128Key, XTS_AES_128_Key, XTS_AES_256_Key, self_test, self_test_status,
};
use bouncycastle_symmetric::modes::CTR;
use fips_helpers::{assert_every_key_admitted, assert_every_key_refused, gcm_key, material};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn a_failure_stops_new_and_existing_keys_for_good() {
    assert_eq!(self_test(), Ok(()));
    assert_every_key_admitted();
    let held = gcm_key().unwrap();
    let mut worker = held.create_encryptor_nonce(&[0; 12]);
    let mut out = [0u8; 16];
    assert!(worker.do_encrypt_out(&[0; 16], &mut out).is_ok());
    // Workers whose next output needs no new block: a GCM encryptor whose tag is masked with the
    // CIPH_K(J0) computed when it was made, and a CTR encryptor with 11 bytes of keystream left
    // from its first call. The modes' `BlockPermutation::assert_operational` calls stop them.
    let mut tag_worker = held.create_encryptor_nonce(&[0; 12]);
    assert!(tag_worker.do_encrypt_out(&[0; 16], &mut out).is_ok());
    let ctr_key =
        AES128Key::<CTR>::from_key_material(&material::<16>(KeyType::SymmetricCipherKey)).unwrap();
    let (_, mut ctr_worker) = ctr_key.create_encryptor(&mut FixedSeedRNG::new(&[0; 12])).unwrap();
    assert_eq!(ctr_worker.do_encrypt_inplace(&mut [0u8; 5]), Ok(5));
    // A CTR encryptor with no keystream left over, whose next call is whole blocks: on a CPU with
    // the AES instructions those go to the hardware kernel through the key's round keys, which
    // make no block call of the permutation's.
    let (_, mut ctr_blocks) = ctr_key.create_encryptor(&mut FixedSeedRNG::new(&[1; 12])).unwrap();

    // An XTS key has no workers: the key encrypts and decrypts a data unit itself.
    let cipher = KeyType::SymmetricCipherKey;
    let xts_128 = XTS_AES_128_Key::from_key_material(&material::<32>(cipher)).unwrap();
    let xts_256 = XTS_AES_256_Key::from_key_material(&material::<64>(cipher)).unwrap();
    let mut unit = [0u8; 32];
    assert_eq!(xts_128.encrypt_inplace(&[0; 16], &mut unit), Ok(32));
    assert_eq!(xts_256.decrypt_inplace(&[0; 16], &mut unit), Ok(32));

    enter_error_state(SelfTestedAlgorithm::TDES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_key_refused(SelfTestStatus::Failed);
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::AES, SelfTestStatus::Failed))
    );
    assert_every_key_refused(SelfTestStatus::Failed);

    // The key and the worker made before the failure produce nothing more.
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            held.encrypt_detached_nonce_out(&[0; 12], b"", &[0; 16], &mut out)
        }))
        .is_err()
    );
    assert!(catch_unwind(AssertUnwindSafe(|| worker.do_encrypt_out(&[0; 16], &mut out))).is_err());
    assert!(catch_unwind(AssertUnwindSafe(|| tag_worker.do_encrypt_final_detached())).is_err());
    assert!(
        catch_unwind(AssertUnwindSafe(|| ctr_worker.do_encrypt_inplace(&mut [0u8; 3]))).is_err()
    );
    // Whole blocks, which a hardware engine's CTR hands to a kernel with the round keys: the
    // hook that gives them out makes the block calls' check.
    assert!(
        catch_unwind(AssertUnwindSafe(|| ctr_blocks.do_encrypt_inplace(&mut [0u8; 64]))).is_err()
    );
    // The XTS keys stop as AES, before they touch the data unit.
    let stopped = |f: &mut dyn FnMut()| {
        let payload = catch_unwind(AssertUnwindSafe(f)).expect_err("not refused");
        *payload.downcast::<String>().expect("a formatted panic message")
    };
    let mut unit = [0xEEu8; 32];
    for message in [
        stopped(&mut || drop(xts_128.encrypt_inplace(&[0; 16], &mut unit))),
        stopped(&mut || drop(xts_128.decrypt_inplace(&[0; 16], &mut unit))),
        stopped(&mut || drop(xts_256.encrypt_inplace(&[0; 16], &mut unit))),
        stopped(&mut || drop(xts_256.decrypt_inplace(&[0; 16], &mut unit))),
    ] {
        assert!(message.starts_with("AES cannot be used: "), "{message}");
    }
    assert_eq!(unit, [0xEE; 32]);
    // An XTS key is refused before any check of the key: one whose halves are equal, which XTS
    // refuses as a key, is answered by the gate.
    let equal_halves = KeyMaterial::<32>::from_bytes_as_type(&[7; 32], cipher).unwrap();
    assert_eq!(
        XTS_AES_128_Key::from_key_material(&equal_halves).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // Nor is a key drawn: the gate answers before the RNG is asked.
    assert_eq!(
        AES128Key::<CTR>::generate(&mut FailingRNG).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        XTS_AES_256_Key::generate(&mut FailingRNG).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
}
