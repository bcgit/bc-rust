//! A failure after the Triple-DES self-test has passed: the module error state stops three-key
//! TDEA, keys that already exist included, and the self-test cannot be re-run. It stops two-key
//! TDEA too, which has no self-test and is behind the module-wide gate. Its own binary, as the
//! error state is process-global and permanent.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::hazmat::{
    BlockIVEncryptionKey, ECBDecryptionKey, ECBEncryptionKey, FixedSeedRNG,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    BlockDecryptionKey, BlockEncryptionKey, FromKeyMaterial, KeyWrappingKey,
    SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::StreamCipherEncryptor;
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::modes::Blocks;
use bouncycastle_symmetric::modes::hazmat::ecb::ECB;
use bouncycastle_symmetric::modes::{CBC, CTR, TKW};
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
fn another_algorithms_failure_stops_three_key_and_two_key_tdea() {
    self_test().expect("the Triple-DES self-test passes");
    // TCBCMMT2.rsp, [DECRYPT] COUNT = 0.
    let two = KeyMaterial::<16>::from_bytes_as_type(
        &[
            0xbc, 0xfe, 0x7f, 0x25, 0xf2, 0xb0, 0xa7, 0x2c, //
            0x62, 0x76, 0xae, 0x1f, 0x38, 0x9d, 0x8a, 0xe9,
        ],
        KeyType::SymmetricCipherKey,
    )
    .unwrap();
    let iv2 = [0xf2, 0x9d, 0x4b, 0xa5, 0x17, 0x2f, 0xd2, 0x97];
    let ct2 = [0x1b, 0x38, 0x89, 0xc9, 0xdb, 0xe1, 0x0d, 0x03];
    let key2 = TDES2Key::<CBC<NoPadding>>::from_key_material(&two).expect("a two-key key");
    assert_eq!(key2.decrypt(&iv2, &ct2).unwrap(), [0x06, 0x11, 0xa4, 0x74, 0xfb, 0x09, 0x09, 0x78]);
    let key = TDES3Key::<CBC<PKCS7>>::from_key_material(&material()).unwrap();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (iv, ct) = key.encrypt(&mut rng, b"before").unwrap();
    // A CTR worker with 5 bytes of keystream left from its first call: its next call needs no new
    // block, so only the mode's `BlockPermutation::assert_operational` call can stop it.
    let ctr_key = TDES3Key::<CTR<CTR_NONCE_LEN, 8>>::from_key_material(&material()).unwrap();
    let (_, mut ctr_worker) = ctr_key.create_encryptor(&mut rng).unwrap();
    assert_eq!(ctr_worker.do_encrypt_inplace(&mut [0u8; 3]), Ok(3));
    // A key to wrap that is zeroized is answered before a wrapper is made.
    let tkw = TDES3Key::<TKW>::from_key_material(&material()).unwrap();
    let zeroized = KeyMaterial::<16>::new();
    assert!(matches!(
        tkw.wrap_key_out(&zeroized, &mut [0u8; 20]),
        Err(SymmetricCipherError::KeyMaterialError(_))
    ));

    // Data that is not whole blocks is answered before a worker is made.
    let block_key = TDES3Key::<CBC<Blocks>>::from_key_material(&material()).unwrap();
    let ecb_key = TDES3Key::<ECB<Blocks>>::from_key_material(&material()).unwrap();
    let unaligned = Err(SymmetricCipherError::DataNotBlockAligned);
    let mut fixed = FixedSeedRNG::new([0u8; 8]);
    assert_eq!(
        BlockEncryptionKey::encrypt_inplace(&block_key, &mut fixed, &mut [0u8; 3]).map(|_| 0),
        unaligned
    );
    assert_eq!(BlockDecryptionKey::decrypt_inplace(&block_key, &[1; 8], &mut [0u8; 3]), unaligned);
    assert_eq!(
        BlockIVEncryptionKey::encrypt_inplace_iv(&block_key, &[1; 8], &mut [0u8; 3]),
        unaligned
    );
    assert_eq!(ECBEncryptionKey::encrypt_inplace(&ecb_key, &mut [0u8; 3]), unaligned);
    assert_eq!(ECBDecryptionKey::decrypt_inplace(&ecb_key, &mut [0u8; 3]), unaligned);

    // Another algorithm's CAST fails: the whole module enters the error state.
    enter_error_state(SelfTestedAlgorithm::AES);
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);

    // No new three-key key.
    assert_eq!(
        TDES3Key::<CBC<PKCS7>>::from_key_material(&material()).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // Nor is a key of the wrong type answered for its type, by either constructor.
    let seed = KeyMaterial::<KEY_LEN>::from_bytes_as_type(&[1; KEY_LEN], KeyType::Seed).unwrap();
    assert_eq!(
        TDES3Key::<CBC<PKCS7>>::from_key_material(&seed).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert_eq!(
        TDES3Key::<CBC<PKCS7>>::from_key_material_allow_weak(&seed).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    // Nor is one drawn: the gate answers before the RNG is asked.
    assert_eq!(
        TDES3Key::<CBC<PKCS7>>::generate(&mut FailingRNG).err(),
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
    // Nor does it answer the zeroized key: the one-shot asks before anything else.
    assert!(
        catch_unwind(AssertUnwindSafe(|| tkw.wrap_key_out(&zeroized, &mut [0u8; 20]))).is_err()
    );
    // Nor the data that is not whole blocks.
    let mut three = [0u8; 3];
    let block_one_shots: [&mut dyn FnMut(&mut [u8]); 5] = [
        &mut |d| drop(BlockEncryptionKey::encrypt_inplace(&block_key, &mut fixed, d)),
        &mut |d| drop(BlockDecryptionKey::decrypt_inplace(&block_key, &[1; 8], d)),
        &mut |d| drop(BlockIVEncryptionKey::encrypt_inplace_iv(&block_key, &[1; 8], d)),
        &mut |d| drop(ECBEncryptionKey::encrypt_inplace(&ecb_key, d)),
        &mut |d| drop(ECBDecryptionKey::decrypt_inplace(&ecb_key, d)),
    ];
    for (i, one_shot) in block_one_shots.into_iter().enumerate() {
        assert!(catch_unwind(AssertUnwindSafe(|| one_shot(&mut three))).is_err(), "{i}");
    }
    // A re-run is refused without running: only a restart leaves the error state.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::TDES, SelfTestStatus::Failed))
    );
    assert_eq!(self_test_status(), SelfTestStatus::Failed);

    // Two-key TDEA has no self-test, and stops with the module: no new key, and the one made
    // before the failure decrypts nothing more.
    assert_eq!(
        TDES2Key::<CBC<NoPadding>>::from_key_material(&two).err(),
        Some(SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed))
    );
    assert!(catch_unwind(AssertUnwindSafe(|| key2.decrypt(&iv2, &ct2))).is_err());
}
