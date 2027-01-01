//! The TDEA keys through the shared conformance suites: construction policy for every mode a key
//! can carry, then the block, symmetric and stream suites on the three-key key, and the one thing
//! a two-key key can do, decrypt.

use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockPermutation, ECBDecryptionKey, KeyExpansion, Mode};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::SymmetricNonceEncryptionKey as _;
use bouncycastle_core::symmetric_key::{
    BlockDecryptionKey, FromKeyMaterial, SymmetricDecryptionKey,
};
use bouncycastle_core::traits::{
    BlockCipherDecryptor, StreamCipherDecryptor, StreamCipherEncryptor,
};
use bouncycastle_core_test_framework::block_cipher::TestFrameworkBlockCipher;
use bouncycastle_core_test_framework::from_key_material::TestFrameworkFromKeyMaterial;
use bouncycastle_core_test_framework::key_wrap::TestFrameworkKeyWrap;
use bouncycastle_core_test_framework::symmetric_ciphers::{AsIV, AsNonce};
use bouncycastle_core_test_framework::symmetric_ciphers::{
    TestFrameworkSeekableStreamCipher, TestFrameworkStreamCipher, TestFrameworkSymmetricCipher,
};
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::modes::hazmat::ecb::ECB;
use bouncycastle_symmetric::modes::{
    Blocks, CBC, CFB, CFB8, CMAC, CTR, KWNames, ModeNames, OFB, TKW,
};
use bouncycastle_symmetric::padding::{NoPadding, PKCS7};
use bouncycastle_symmetric::tdes::hazmat::{TDES2Internal, TDESInternal};
use bouncycastle_symmetric::tdes::{
    BLOCK_LEN, CTR_NONCE_LEN, KEY_LEN, KEY_LEN_2KEY, TDES2Key, TDES3Key,
};

/// The CTR mode at the alias's split: a 6-byte nonce on the 8-byte block.
type Ctr6 = CTR<CTR_NONCE_LEN, BLOCK_LEN>;

fn material<const N: usize>() -> KeyMaterial<N> {
    // Distinct, non-weak components at either bundle length.
    let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).expect("a valid key")
}

fn key3<M: Mode<TDESInternal>>() -> TDES3Key<M> {
    TDES3Key::from_key_material(&material::<KEY_LEN>()).expect("a valid key bundle")
}

fn key2<M: Mode<TDES2Internal>>() -> TDES2Key<M> {
    TDES2Key::from_key_material(&material::<KEY_LEN_2KEY>()).expect("a valid two-key bundle")
}

fn rng() -> HashDRBG_SHA512 {
    HashDRBG_SHA512::new_from_os()
}

fn construction_suite<M>(name: &'static str, name_2key: &'static str)
where
    M: Mode<TDESInternal> + Mode<TDES2Internal>,
{
    let framework = TestFrameworkFromKeyMaterial::new();
    framework.test::<KEY_LEN, TDES3Key<M>>(name, SecurityStrength::_112bit);
    framework.test::<KEY_LEN_2KEY, TDES2Key<M>>(name_2key, SecurityStrength::None);
}

#[test]
fn every_mode_key_enforces_the_material_policy() {
    construction_suite::<CBC<Blocks>>(TDESInternal::CBC_ALG_NAME, TDES2Internal::CBC_ALG_NAME);
    construction_suite::<CBC<PKCS7>>(TDESInternal::CBC_ALG_NAME, TDES2Internal::CBC_ALG_NAME);
    construction_suite::<CBC<NoPadding>>(TDESInternal::CBC_ALG_NAME, TDES2Internal::CBC_ALG_NAME);
    construction_suite::<ECB<Blocks>>(TDESInternal::ECB_ALG_NAME, TDES2Internal::ECB_ALG_NAME);
    construction_suite::<ECB<PKCS7>>(TDESInternal::ECB_ALG_NAME, TDES2Internal::ECB_ALG_NAME);
    construction_suite::<CFB>(TDESInternal::CFB_ALG_NAME, TDES2Internal::CFB_ALG_NAME);
    construction_suite::<CFB8>(TDESInternal::CFB8_ALG_NAME, TDES2Internal::CFB8_ALG_NAME);
    construction_suite::<OFB>(TDESInternal::OFB_ALG_NAME, TDES2Internal::OFB_ALG_NAME);
    construction_suite::<Ctr6>(TDESInternal::CTR_ALG_NAME, TDES2Internal::CTR_ALG_NAME);
    construction_suite::<TKW>(TDESInternal::KW_ALG_NAME, TDES2Internal::KW_ALG_NAME);
}

/// The key-wrap suite over the three-key bundle: round trips, the length helpers, the error
/// cases and tamper rejection, at the shortest plaintext and two longer ones. The answers are
/// CAVP's, in `tdes_tkw_cavp_tests.rs`; the two-key bundle unwraps only, in
/// `tdes_tkw_reference_tests.rs`.
#[test]
fn tkw_keys_pass_the_key_wrap_framework() {
    let tf = TestFrameworkKeyWrap::new();
    tf.test::<KEY_LEN, 8, 12, TDES3Key<TKW>>();
    tf.test::<KEY_LEN, 16, 20, TDES3Key<TKW>>();
    tf.test::<KEY_LEN, 36, 40, TDES3Key<TKW>>();
}

#[test]
fn cbc_blocks_key_passes_the_block_cipher_framework() {
    TestFrameworkBlockCipher::new()
        .test_key::<KEY_LEN, BLOCK_LEN, BLOCK_LEN, _>(&key3::<CBC<Blocks>>(), &mut rng());
}

#[test]
fn ecb_blocks_key_passes_the_block_cipher_framework() {
    TestFrameworkBlockCipher::new().test_ecb_key::<KEY_LEN, BLOCK_LEN, _>(&key3::<ECB<Blocks>>());
}

#[test]
fn padded_keys_pass_the_symmetric_cipher_framework() {
    let framework = TestFrameworkSymmetricCipher::new();
    framework.test_key::<KEY_LEN, BLOCK_LEN, BLOCK_LEN, _, AsIV>(&key3::<CBC<PKCS7>>(), &mut rng());
    framework.test_key::<KEY_LEN, 0, BLOCK_LEN, _, AsNonce>(&key3::<ECB<PKCS7>>(), &mut rng());
}

#[test]
fn no_padding_keys_pass_the_symmetric_cipher_framework() {
    let mut framework = TestFrameworkSymmetricCipher::new();
    framework.required_alignment = BLOCK_LEN;
    framework
        .test_key::<KEY_LEN, BLOCK_LEN, BLOCK_LEN, _, AsIV>(&key3::<CBC<NoPadding>>(), &mut rng());
    framework.test_key::<KEY_LEN, 0, BLOCK_LEN, _, AsNonce>(&key3::<ECB<NoPadding>>(), &mut rng());
}

#[test]
fn stream_mode_keys_pass_the_stream_cipher_framework() {
    let framework = TestFrameworkStreamCipher::new();
    framework.test_key::<KEY_LEN, BLOCK_LEN, _, AsIV>(&key3::<CFB>(), &mut rng());
    framework.test_key::<KEY_LEN, BLOCK_LEN, _, AsIV>(&key3::<CFB8>(), &mut rng());
    framework.test_key::<KEY_LEN, BLOCK_LEN, _, AsNonce>(&key3::<OFB>(), &mut rng());
    framework.test_key::<KEY_LEN, CTR_NONCE_LEN, _, AsNonce>(&key3::<Ctr6>(), &mut rng());
}

/// The CTR workers seek, up to the end of the 2-byte counter: `2^16` blocks of 8 bytes.
#[test]
fn ctr_workers_pass_the_seek_framework() {
    TestFrameworkSeekableStreamCipher::new()
        .test_key::<KEY_LEN, CTR_NONCE_LEN, _>(&key3::<Ctr6>(), (BLOCK_LEN as u64) << 16);
}

/// A two-key key hands out decryptors for every mode, and they decrypt what the raw two-key
/// permutation encrypted. (Its encryptors do not compile; see `TDES2Internal`.) The CAVP MMT2
/// vectors in `tdes_cavp_mmt_tests.rs` are the real check; this pins the wiring.
#[test]
fn two_key_keys_decrypt() {
    let perm = TDES2Internal::new(&material::<KEY_LEN_2KEY>()).unwrap();
    let plaintext = [[0x11u8; BLOCK_LEN], [0x22u8; BLOCK_LEN]];

    // ECB: block by block.
    let mut ct = plaintext;
    for block in ct.iter_mut() {
        perm.encrypt_block(block);
    }
    let mut back = ct;
    key2::<ECB<Blocks>>().create_decryptor().do_decrypt_blocks_inplace(&mut back).unwrap();
    assert_eq!(back, plaintext);

    // CBC: `C_j = CIPH(P_j ^ C_{j-1})`, done by hand.
    let iv = [0xA5u8; BLOCK_LEN];
    let mut ct = plaintext;
    let mut prev = iv;
    for block in ct.iter_mut() {
        for (b, p) in block.iter_mut().zip(prev) {
            *b ^= p;
        }
        perm.encrypt_block(block);
        prev = *block;
    }
    let mut back = ct;
    key2::<CBC<Blocks>>().create_decryptor(&iv).do_decrypt_blocks_inplace(&mut back).unwrap();
    assert_eq!(back, plaintext);

    // CFB64: `C_j = P_j ^ CIPH(C_{j-1})`, so decryption only needs the forward function.
    let mut ct = plaintext;
    let mut prev = iv;
    for block in ct.iter_mut() {
        let mut keystream = prev;
        perm.encrypt_block(&mut keystream);
        for (b, k) in block.iter_mut().zip(keystream) {
            *b ^= k;
        }
        prev = *block;
    }
    let mut back = ct.as_flattened().to_vec();
    key2::<CFB>().create_decryptor(&iv).do_decrypt_inplace(&mut back).unwrap();
    assert_eq!(back, plaintext.as_flattened());

    // OFB: `C_j = P_j ^ O_j`, `O_j = CIPH(O_{j-1})`, `O_0 = IV`.
    let mut ct = plaintext;
    let mut o = iv;
    for block in ct.iter_mut() {
        perm.encrypt_block(&mut o);
        for (b, k) in block.iter_mut().zip(o) {
            *b ^= k;
        }
    }
    let mut back = ct.as_flattened().to_vec();
    key2::<OFB>().create_decryptor(&iv).do_decrypt_inplace(&mut back).unwrap();
    assert_eq!(back, plaintext.as_flattened());

    // CTR: `C_j = P_j ^ CIPH(nonce || j)`, counter from zero.
    let nonce = [1u8, 2, 3, 4, 5, 6];
    let mut ct = plaintext;
    for (j, block) in ct.iter_mut().enumerate() {
        let mut counter_block = [0u8; BLOCK_LEN];
        counter_block[..CTR_NONCE_LEN].copy_from_slice(&nonce);
        counter_block[CTR_NONCE_LEN..].copy_from_slice(&(j as u16).to_be_bytes());
        perm.encrypt_block(&mut counter_block);
        for (b, k) in block.iter_mut().zip(counter_block) {
            *b ^= k;
        }
    }
    let mut back = ct.as_flattened().to_vec();
    key2::<Ctr6>().create_decryptor(&nonce).do_decrypt_inplace(&mut back).unwrap();
    assert_eq!(back, plaintext.as_flattened());

    // ...and the symmetric one-shot on a padded two-key key opens a PKCS7-padded message.
    let padded = *b"hello\x03\x03\x03";
    let mut ct = padded;
    perm.encrypt_block(&mut ct);
    assert_eq!(key2::<ECB<PKCS7>>().decrypt(&[], &ct).unwrap(), b"hello");
}

/// `material::<N>()` with one bit of its last byte flipped.
fn material_flipped<const N: usize>(bit: u8) -> KeyMaterial<N> {
    let mut bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    bytes[N - 1] ^= bit;
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).expect("a valid key")
}

/// Equality is over the expanded schedule, so it follows the material as the engine sees it: the
/// same bytes compare equal, as does a clone, a flipped key bit does not, and a flipped parity bit
/// (the last bit of a key byte, which PC-1 drops) still does. Keys have no `Debug`, hence
/// `assert!` over `==`.
#[test]
fn keys_compare_equal_exactly_when_their_material_does_to_the_engine() {
    let key = key3::<Ctr6>();
    assert!(key == key.clone());
    assert!(key == key3::<Ctr6>());
    assert!(
        key != TDES3Key::<Ctr6>::from_key_material(&material_flipped::<KEY_LEN>(0x02)).unwrap()
    );
    assert!(
        key == TDES3Key::<Ctr6>::from_key_material(&material_flipped::<KEY_LEN>(0x01)).unwrap()
    );

    let key = key2::<Ctr6>();
    assert!(key == key2::<Ctr6>());
    assert!(
        key != TDES2Key::<Ctr6>::from_key_material(&material_flipped::<KEY_LEN_2KEY>(0x02))
            .unwrap()
    );
}

/// A key under a MAC mode has no role here, and its `KEY_TYPE` is the `MACKey` the mode asks
/// for: cipher material is refused for its type, and MAC material by the engine, so the
/// constructor never contradicts the constant and `generate` fails the same way.
#[test]
fn a_mac_mode_key_refuses_every_material_consistently() {
    fn refused<K>(r: Result<K, SymmetricCipherError>) {
        assert!(matches!(
            r,
            Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
        ));
    }
    fn mac_material<const N: usize>() -> KeyMaterial<N> {
        let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
        KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::MACKey).unwrap()
    }
    type Mac3 = TDES3Key<CMAC<BLOCK_LEN>>;
    type Mac2 = TDES2Key<CMAC<BLOCK_LEN>>;
    assert_eq!(Mac3::KEY_TYPE, KeyType::MACKey);
    assert_eq!(Mac2::KEY_TYPE, KeyType::MACKey);
    refused(Mac3::from_key_material(&material::<KEY_LEN>()));
    refused(Mac3::from_key_material(&mac_material::<KEY_LEN>()));
    refused(Mac3::generate(&mut rng()));
    refused(Mac2::from_key_material(&material::<KEY_LEN_2KEY>()));
    refused(Mac2::from_key_material(&mac_material::<KEY_LEN_2KEY>()));
    refused(Mac2::generate(&mut rng()));
}

/// The counter limit, through a key: under `CTR<7, 8>` the counter is one byte, so the 256th
/// block is the last the mode will produce, and the byte after it is refused rather than
/// repeating the keystream (`bouncycastle_symmetric::modes::CTRWorker`'s rule, pinned here on a TDES key
/// so that the key-object path reaches it).
#[test]
fn a_ctr_key_refuses_the_byte_after_the_counter_wraps() {
    let key = key3::<CTR<7, BLOCK_LEN>>();
    let nonce = [0x5au8; 7];
    let mut enc = key.create_encryptor_nonce(&nonce);

    let mut data = vec![0u8; 256 * BLOCK_LEN];
    enc.do_encrypt_inplace(&mut data).expect("256 blocks fill a one-byte counter exactly");

    let mut one = [0u8; 1];
    assert!(
        matches!(enc.do_encrypt_inplace(&mut one), Err(SymmetricCipherError::DataLimitExceeded)),
        "the 2049th byte must be refused, not encrypted under a repeated counter block"
    );
}
