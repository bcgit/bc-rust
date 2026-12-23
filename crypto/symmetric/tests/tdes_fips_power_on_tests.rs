//! The FIPS 140-3 Triple-DES self-test and three-key key gate: the first three-key key runs the
//! self-test, several threads asking for their first key at once all wait for the one run, and a
//! re-run keeps keys working. The status is process-global, so the whole sequence is one test in
//! its own binary.

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    FromKeyMaterial, MACGenerationKey, MACVerificationKey, SymmetricDecryptionKey,
    SymmetricEncryptionKey,
};
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::modes::{CBC, CMAC, TKW};
use bouncycastle_symmetric::padding::{NoPadding, PKCS7};
use bouncycastle_symmetric::tdes::hazmat::TDESInternal;
use bouncycastle_symmetric::tdes::{
    BLOCK_LEN, KEY_LEN, TDES2Key, TDES3Key, self_test, self_test_status,
};
use std::sync::Barrier;

/// NIST CAVP TECBMMT3.rsp, [ENCRYPT] COUNT = 0: KEY1 || KEY2 || KEY3, PLAINTEXT, CIPHERTEXT.
const KEY3: [u8; KEY_LEN] = [
    0xe9, 0x7c, 0x83, 0x13, 0xba, 0x26, 0x5d, 0x43, //
    0x25, 0x4c, 0xbf, 0x9e, 0x8f, 0x7c, 0x2a, 0xa8, //
    0xa7, 0x54, 0xd6, 0x5e, 0x8a, 0xe9, 0x97, 0xe3,
];
const PT: [u8; BLOCK_LEN] = [0x46, 0x56, 0xed, 0x81, 0xa8, 0xbc, 0x58, 0xa9];
const CT: [u8; BLOCK_LEN] = [0x42, 0x6a, 0x0a, 0xc2, 0x65, 0x86, 0xbf, 0x6c];

fn material(key_type: KeyType) -> KeyMaterial<KEY_LEN> {
    KeyMaterial::from_bytes_as_type(&KEY3, key_type).unwrap()
}

/// Two-key TDEA is outside the Triple-DES gate: NIST CAVP TCBCMMT2.rsp, [DECRYPT] COUNT = 0.
fn assert_two_key_decrypts() {
    let material = KeyMaterial::<16>::from_bytes_as_type(
        &[
            0xbc, 0xfe, 0x7f, 0x25, 0xf2, 0xb0, 0xa7, 0x2c, //
            0x62, 0x76, 0xae, 0x1f, 0x38, 0x9d, 0x8a, 0xe9,
        ],
        KeyType::SymmetricCipherKey,
    )
    .unwrap();
    let key = TDES2Key::<CBC<NoPadding>>::from_key_material(&material).expect("a two-key key");
    let iv = [0xf2, 0x9d, 0x4b, 0xa5, 0x17, 0x2f, 0xd2, 0x97];
    let ct = [0x1b, 0x38, 0x89, 0xc9, 0xdb, 0xe1, 0x0d, 0x03];
    assert_eq!(key.decrypt(&iv, &ct).unwrap(), [0x06, 0x11, 0xa4, 0x74, 0xfb, 0x09, 0x09, 0x78]);
}

/// The three-key engine and a CBC key work once the self-test has passed.
fn assert_three_key_works() -> TDES3Key<CBC<PKCS7>> {
    let cipher = material(KeyType::SymmetricCipherKey);
    let engine = TDESInternal::new(&cipher).expect("the gate admits after the self-test");
    let mut block = PT;
    engine.encrypt_block(&mut block);
    assert_eq!(block, CT);
    engine.decrypt_block(&mut block);
    assert_eq!(block, PT);

    let mac = material(KeyType::MACKey);
    let cmac = BlockCipherKey::<TDESInternal, CMAC<BLOCK_LEN>>::from_key_material(&mac).unwrap();
    let tag = cmac.mac(b"message");
    cmac.verify(b"message", &tag).expect("CMAC over a gated engine");
    TDES3Key::<TKW>::from_key_material(&cipher).expect("TKW");

    let key = TDES3Key::<CBC<PKCS7>>::from_key_material(&cipher).unwrap();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (iv, ct) = key.encrypt(&mut rng, b"hello").unwrap();
    assert_eq!(key.decrypt(&iv, &ct).unwrap(), b"hello");
    key
}

#[test]
fn keys_on_first_use_and_through_a_re_run() {
    // Two-key TDEA passes the module-wide gate only, so using it does not run the self-test.
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_two_key_decrypts();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use of three-key TDEA, from several threads at once: one runs the self-test (the KAT's
    // own keys bypass the gate, so the run does not wait on itself), the others wait for it, and
    // every key is made only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                assert_three_key_works();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    let key = assert_three_key_works();

    // A re-run (the on-demand periodic self-test) passes again, and keys made before it still
    // work, as do new ones.
    self_test().expect("the re-run passes");
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (iv, ct) = key.encrypt(&mut rng, b"again").unwrap();
    assert_eq!(key.decrypt(&iv, &ct).unwrap(), b"again");
    assert_three_key_works();
    assert_two_key_decrypts();
}
