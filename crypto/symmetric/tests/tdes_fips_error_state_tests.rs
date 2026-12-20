//! A failure after the Triple-DES self-test has passed: the module error state stops three-key
//! TDEA, keys that already exist included, and the self-test cannot be re-run. Its own binary, as
//! the error state is process-global and permanent.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::StreamCipherEncryptor;
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::modes::{CBC, CTR};
use bouncycastle_symmetric::padding::{NoPadding, PKCS7};
use bouncycastle_symmetric::tdes::{
    CTR_NONCE_LEN, KEY_LEN, TDES2Key, TDES3Key, self_test, self_test_status,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn material() -> KeyMaterial<KEY_LEN> {
    let bytes: [u8; KEY_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap()
}

#[test]
fn another_algorithms_failure_stops_three_key_tdea() {
    self_test().expect("the Triple-DES self-test passes");
    let key = TDES3Key::<CBC<PKCS7>>::from_key_material(&material()).unwrap();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (iv, ct) = key.encrypt(&mut rng, b"before").unwrap();
    // A CTR worker with 5 bytes of keystream left from its first call: its next call needs no new
    // block, so only the mode's `BlockPermutation::assert_operational` call can stop it.
    let ctr_key = TDES3Key::<CTR<CTR_NONCE_LEN, 8>>::from_key_material(&material()).unwrap();
    let (_, mut ctr_worker) = ctr_key.create_encryptor(&mut rng).unwrap();
    assert_eq!(ctr_worker.do_encrypt_inplace(&mut [0u8; 3]), Ok(3));

    // Another algorithm's CAST fails: the whole module enters the error state.
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);

    // No new three-key key.
    assert_eq!(
        TDES3Key::<CBC<PKCS7>>::from_key_material(&material()).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // The existing key panics rather than produce output, in either direction. The IV comes from
    // a fixed seed: a SHA-2 DRBG is in the error state too, and would panic before TDEA did.
    let mut rng = FixedSeedRNG::new([0u8; 8]);
    assert!(catch_unwind(AssertUnwindSafe(|| key.encrypt(&mut rng, b"after"))).is_err());
    assert!(catch_unwind(AssertUnwindSafe(|| key.decrypt(&iv, &ct))).is_err());
    assert!(
        catch_unwind(AssertUnwindSafe(|| ctr_worker.do_encrypt_inplace(&mut [0u8; 3]))).is_err()
    );
    // A re-run is refused without running: only a restart leaves the error state.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::TDES, SelfTestStatus::Failed))
    );
    assert_eq!(self_test_status(), SelfTestStatus::Failed);

    // Two-key TDEA is outside the module and keeps decrypting (TCBCMMT2.rsp, [DECRYPT] COUNT = 0).
    let two = KeyMaterial::<16>::from_bytes_as_type(
        &[
            0xbc, 0xfe, 0x7f, 0x25, 0xf2, 0xb0, 0xa7, 0x2c, //
            0x62, 0x76, 0xae, 0x1f, 0x38, 0x9d, 0x8a, 0xe9,
        ],
        KeyType::SymmetricCipherKey,
    )
    .unwrap();
    let key2 = TDES2Key::<CBC<NoPadding>>::from_key_material(&two).expect("two-key is ungated");
    let pt = key2
        .decrypt(
            &[0xf2, 0x9d, 0x4b, 0xa5, 0x17, 0x2f, 0xd2, 0x97],
            &[0x1b, 0x38, 0x89, 0xc9, 0xdb, 0xe1, 0x0d, 0x03],
        )
        .unwrap();
    assert_eq!(pt, [0x06, 0x11, 0xa4, 0x74, 0xfb, 0x09, 0x09, 0x78]);
}
