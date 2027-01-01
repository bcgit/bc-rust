//! What each public ARIA alias is: the algorithm it reports and the type it resolves to.
//!
//! Each alias reports its own algorithm through `Algorithm`, not the engine it is built on:
//! `ARIA_CBC_128` is `"ARIA_CBC_128"`, while `ARIA128Internal` stays `"ARIA-128"`. The strength
//! is the key's. The direction and the padding are type parameters of one algorithm, not
//! different algorithms, so every combination of them must report the same name.

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::Algorithm;
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
use bouncycastle_symmetric::aria::{
    ARIA_CBC_128, ARIA_CBC_192, ARIA_CBC_256, ARIA_CFB_128, ARIA_CFB_192, ARIA_CFB_256,
    ARIA_CFB8_128, ARIA_CFB8_192, ARIA_CFB8_256, ARIA_CTR_128, ARIA_CTR_192, ARIA_CTR_256,
    ARIA_KW_128, ARIA_KW_192, ARIA_KW_256, ARIA_KWP_128, ARIA_KWP_192, ARIA_KWP_256, ARIA_OFB_128,
    ARIA_OFB_192, ARIA_OFB_256, ARIA128Key, BLOCK_LEN, LANES,
};
use bouncycastle_symmetric::modes::CTR_NONCE_LEN;
use bouncycastle_symmetric::modes::{
    CBC, CBCWorker, CFB, CFB8, CFB8Worker, CFBWorker, CTR, CTRWorker, OFB, OFBWorker,
};
use bouncycastle_symmetric::padding::{
    NoPadding, PKCS7, PaddedBlockCipherDecryptor, PaddedBlockCipherEncryptor,
};
use bouncycastle_symmetric::{Decrypting, Encrypting};
use core::mem::size_of;

/// Both directions of one algorithm report `name` and `strength`.
fn check<Enc: Algorithm, Dec: Algorithm>(name: &str, strength: SecurityStrength) {
    assert_eq!(Enc::ALG_NAME, name);
    assert_eq!(Dec::ALG_NAME, name);
    assert_eq!(Enc::MAX_SECURITY_STRENGTH, strength, "{name}");
    assert_eq!(Dec::MAX_SECURITY_STRENGTH, strength, "{name}");
}

#[test]
fn cbc() {
    use SecurityStrength::*;
    check::<ARIA_CBC_128<'_, Encrypting, PKCS7>, ARIA_CBC_128<'_, Decrypting, PKCS7>>(
        "ARIA_CBC_128", _128bit,
    );
    check::<ARIA_CBC_128<'_, Encrypting, NoPadding>, ARIA_CBC_128<'_, Decrypting, NoPadding>>(
        "ARIA_CBC_128", _128bit,
    );
    check::<ARIA_CBC_192<'_, Encrypting, PKCS7>, ARIA_CBC_192<'_, Decrypting, PKCS7>>(
        "ARIA_CBC_192", _192bit,
    );
    check::<ARIA_CBC_256<'_, Encrypting, PKCS7>, ARIA_CBC_256<'_, Decrypting, PKCS7>>(
        "ARIA_CBC_256", _256bit,
    );
}

#[test]
fn cfb_cfb8_ctr() {
    use SecurityStrength::*;
    check::<ARIA_CFB_128<'_, Encrypting>, ARIA_CFB_128<'_, Decrypting>>("ARIA_CFB_128", _128bit);
    check::<ARIA_CFB_192<'_, Encrypting>, ARIA_CFB_192<'_, Decrypting>>("ARIA_CFB_192", _192bit);
    check::<ARIA_CFB_256<'_, Encrypting>, ARIA_CFB_256<'_, Decrypting>>("ARIA_CFB_256", _256bit);
    check::<ARIA_CFB8_128<'_, Encrypting>, ARIA_CFB8_128<'_, Decrypting>>("ARIA_CFB8_128", _128bit);
    check::<ARIA_CFB8_192<'_, Encrypting>, ARIA_CFB8_192<'_, Decrypting>>("ARIA_CFB8_192", _192bit);
    check::<ARIA_CFB8_256<'_, Encrypting>, ARIA_CFB8_256<'_, Decrypting>>("ARIA_CFB8_256", _256bit);
    check::<ARIA_CTR_128<'_, Encrypting>, ARIA_CTR_128<'_, Decrypting>>("ARIA_CTR_128", _128bit);
    check::<ARIA_CTR_192<'_, Encrypting>, ARIA_CTR_192<'_, Decrypting>>("ARIA_CTR_192", _192bit);
    check::<ARIA_CTR_256<'_, Encrypting>, ARIA_CTR_256<'_, Decrypting>>("ARIA_CTR_256", _256bit);
    check::<ARIA_OFB_128<'_, Encrypting>, ARIA_OFB_128<'_, Decrypting>>("ARIA_OFB_128", _128bit);
    check::<ARIA_OFB_192<'_, Encrypting>, ARIA_OFB_192<'_, Decrypting>>("ARIA_OFB_192", _192bit);
    check::<ARIA_OFB_256<'_, Encrypting>, ARIA_OFB_256<'_, Decrypting>>("ARIA_OFB_256", _256bit);
}

/// One worker serves both halves of a key wrap, so each alias is checked against itself.
#[test]
fn kw_kwp() {
    use SecurityStrength::*;
    check::<ARIA_KW_128<'_, Encrypting>, ARIA_KW_128<'_, Decrypting>>("ARIA_KW_128", _128bit);
    check::<ARIA_KW_192<'_, Encrypting>, ARIA_KW_192<'_, Decrypting>>("ARIA_KW_192", _192bit);
    check::<ARIA_KW_256<'_, Encrypting>, ARIA_KW_256<'_, Decrypting>>("ARIA_KW_256", _256bit);
    check::<ARIA_KWP_128<'_, Encrypting>, ARIA_KWP_128<'_, Decrypting>>("ARIA_KWP_128", _128bit);
    check::<ARIA_KWP_192<'_, Encrypting>, ARIA_KWP_192<'_, Decrypting>>("ARIA_KWP_192", _192bit);
    check::<ARIA_KWP_256<'_, Encrypting>, ARIA_KWP_256<'_, Decrypting>>("ARIA_KWP_256", _256bit);
}

#[test]
fn the_engines_keep_their_own_names() {
    assert_eq!(ARIA128Internal::ALG_NAME, "ARIA-128");
    assert_eq!(ARIA192Internal::ALG_NAME, "ARIA-192");
    assert_eq!(ARIA256Internal::ALG_NAME, "ARIA-256");
    assert_eq!(ARIA128Internal::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);
    assert_eq!(ARIA192Internal::MAX_SECURITY_STRENGTH, SecurityStrength::_192bit);
    assert_eq!(ARIA256Internal::MAX_SECURITY_STRENGTH, SecurityStrength::_256bit);
}

/// The aliases must resolve to exactly the types they claim to, at both directions, and be what
/// the keys hand out. A type alias that quietly resolved to something else would still compile
/// everywhere it is used, so this pins the projection by asserting the layouts coincide with the
/// fully spelled-out types.
#[test]
fn the_aliases_name_the_expected_types() {
    assert_eq!(
        size_of::<ARIA_CBC_128<'_, Encrypting, PKCS7>>(),
        size_of::<
            PaddedBlockCipherEncryptor<
                CBCWorker<'_, ARIA128Internal, Encrypting, BLOCK_LEN>,
                PKCS7,
                BLOCK_LEN,
                BLOCK_LEN,
            >,
        >()
    );
    assert_eq!(
        size_of::<ARIA_CBC_192<'_, Decrypting, PKCS7>>(),
        size_of::<
            PaddedBlockCipherDecryptor<
                CBCWorker<'_, ARIA192Internal, Decrypting, BLOCK_LEN>,
                PKCS7,
                BLOCK_LEN,
                BLOCK_LEN,
            >,
        >()
    );
    assert_eq!(
        size_of::<ARIA_CBC_256<'_, Encrypting, NoPadding>>(),
        size_of::<
            PaddedBlockCipherEncryptor<
                CBCWorker<'_, ARIA256Internal, Encrypting, BLOCK_LEN>,
                NoPadding,
                BLOCK_LEN,
                BLOCK_LEN,
            >,
        >()
    );
    // The two directions are genuinely different types, so the encryptor and the decryptor do not
    // have to agree in size -- and here they do not, which is itself evidence the projection
    // selected two different adapters rather than one.
    assert_ne!(
        size_of::<ARIA_CBC_128<'_, Encrypting, PKCS7>>(),
        size_of::<ARIA_CBC_128<'_, Decrypting, PKCS7>>()
    );

    assert_eq!(
        size_of::<ARIA_CFB_128<'_, Encrypting>>(),
        size_of::<CFBWorker<'_, ARIA128Internal, Encrypting, BLOCK_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CFB_192<'_, Decrypting>>(),
        size_of::<CFBWorker<'_, ARIA192Internal, Decrypting, BLOCK_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CFB_256<'_, Encrypting>>(),
        size_of::<CFBWorker<'_, ARIA256Internal, Encrypting, BLOCK_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CFB8_128<'_, Encrypting>>(),
        size_of::<CFB8Worker<'_, ARIA128Internal, Encrypting, BLOCK_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CFB8_192<'_, Decrypting>>(),
        size_of::<CFB8Worker<'_, ARIA192Internal, Decrypting, BLOCK_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CFB8_256<'_, Encrypting>>(),
        size_of::<CFB8Worker<'_, ARIA256Internal, Encrypting, BLOCK_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CTR_128<'_, Encrypting>>(),
        size_of::<CTRWorker<'_, ARIA128Internal, Encrypting, BLOCK_LEN, CTR_NONCE_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CTR_192<'_, Decrypting>>(),
        size_of::<CTRWorker<'_, ARIA192Internal, Decrypting, BLOCK_LEN, CTR_NONCE_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_CTR_256<'_, Encrypting>>(),
        size_of::<CTRWorker<'_, ARIA256Internal, Encrypting, BLOCK_LEN, CTR_NONCE_LEN>>()
    );
    assert_eq!(
        size_of::<ARIA_OFB_128<'_, Encrypting>>(),
        size_of::<OFBWorker<'_, ARIA128Internal, Encrypting, BLOCK_LEN>>()
    );

    // ...and the key hands out exactly those types.
    let bytes: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let material =
        KeyMaterial::<16>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let key = ARIA128Key::<CBC<PKCS7>>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_128<'_, Encrypting, PKCS7> = enc;
    let _: ARIA_CBC_128<'_, Decrypting, PKCS7> = key.create_decryptor(&iv);
    let key = ARIA128Key::<CFB>::from_key_material(&material).unwrap();
    let _: ARIA_CFB_128<'_, Encrypting> = key.create_encryptor(&mut rng).unwrap().1;
    let key = ARIA128Key::<CFB8>::from_key_material(&material).unwrap();
    let _: ARIA_CFB8_128<'_, Encrypting> = key.create_encryptor(&mut rng).unwrap().1;
    let key = ARIA128Key::<CTR>::from_key_material(&material).unwrap();
    let (nonce, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CTR_128<'_, Encrypting> = enc;
    let _: ARIA_CTR_128<'_, Decrypting> = key.create_decryptor(&nonce);
    let key = ARIA128Key::<OFB>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_OFB_128<'_, Encrypting> = enc;
    let _: ARIA_OFB_128<'_, Decrypting> = key.create_decryptor(&iv);
}

/// The const parameters are ARIA's, and four lanes of four-byte class words fill the 16 byte
/// positions of the `u16` planes.
#[test]
fn the_const_parameters_are_arias() {
    assert_eq!(BLOCK_LEN, 16);
    assert_eq!(LANES * 4, 16, "four lanes of one class word each fill the circuit");
}

/// The engines report their own names and key-length strengths.
#[test]
fn the_engines_report_their_key_length() {
    use SecurityStrength::*;
    assert_eq!(<ARIA128Internal as Algorithm>::ALG_NAME, "ARIA-128");
    assert_eq!(<ARIA192Internal as Algorithm>::ALG_NAME, "ARIA-192");
    assert_eq!(<ARIA256Internal as Algorithm>::ALG_NAME, "ARIA-256");
    assert_eq!(<ARIA128Internal as Algorithm>::MAX_SECURITY_STRENGTH, _128bit);
    assert_eq!(<ARIA192Internal as Algorithm>::MAX_SECURITY_STRENGTH, _192bit);
    assert_eq!(<ARIA256Internal as Algorithm>::MAX_SECURITY_STRENGTH, _256bit);
}

/// The engines are exactly their round keys, the sizes the module docs quote: 13, 15 or 17 round
/// keys of 16 bytes and nothing else, no direction flag, no round counter, no initialised marker.
#[test]
fn the_engines_are_exactly_their_round_keys() {
    assert_eq!(size_of::<ARIA128Internal>(), 208);
    assert_eq!(size_of::<ARIA192Internal>(), 240);
    assert_eq!(size_of::<ARIA256Internal>(), 272);
}

/// Each ciphertext-stealing alias reports its variant's name, `CTS` reports CBC-CS3's, being that
/// type, and the keys hand out exactly the aliased workers.
#[test]
fn cbc_cs() {
    use SecurityStrength::*;
    use bouncycastle_symmetric::aria::{
        ARIA_CBC_CS1_128, ARIA_CBC_CS1_192, ARIA_CBC_CS1_256, ARIA_CBC_CS2_128, ARIA_CBC_CS2_192,
        ARIA_CBC_CS2_256, ARIA_CBC_CS3_128, ARIA_CBC_CS3_192, ARIA_CBC_CS3_256, ARIA_CTS_128,
        ARIA_CTS_192, ARIA_CTS_256, ARIA128Key, ARIA192Key, ARIA256Key,
    };
    use bouncycastle_symmetric::modes::{CBC_CS1, CBC_CS2, CBC_CS3, CTS};

    check::<ARIA_CBC_CS1_128<'_, Encrypting>, ARIA_CBC_CS1_128<'_, Decrypting>>(
        "ARIA_CBC_CS1_128", _128bit,
    );
    check::<ARIA_CBC_CS1_192<'_, Encrypting>, ARIA_CBC_CS1_192<'_, Decrypting>>(
        "ARIA_CBC_CS1_192", _192bit,
    );
    check::<ARIA_CBC_CS1_256<'_, Encrypting>, ARIA_CBC_CS1_256<'_, Decrypting>>(
        "ARIA_CBC_CS1_256", _256bit,
    );
    check::<ARIA_CBC_CS2_128<'_, Encrypting>, ARIA_CBC_CS2_128<'_, Decrypting>>(
        "ARIA_CBC_CS2_128", _128bit,
    );
    check::<ARIA_CBC_CS2_192<'_, Encrypting>, ARIA_CBC_CS2_192<'_, Decrypting>>(
        "ARIA_CBC_CS2_192", _192bit,
    );
    check::<ARIA_CBC_CS2_256<'_, Encrypting>, ARIA_CBC_CS2_256<'_, Decrypting>>(
        "ARIA_CBC_CS2_256", _256bit,
    );
    check::<ARIA_CBC_CS3_128<'_, Encrypting>, ARIA_CBC_CS3_128<'_, Decrypting>>(
        "ARIA_CBC_CS3_128", _128bit,
    );
    check::<ARIA_CBC_CS3_192<'_, Encrypting>, ARIA_CBC_CS3_192<'_, Decrypting>>(
        "ARIA_CBC_CS3_192", _192bit,
    );
    check::<ARIA_CBC_CS3_256<'_, Encrypting>, ARIA_CBC_CS3_256<'_, Decrypting>>(
        "ARIA_CBC_CS3_256", _256bit,
    );
    check::<ARIA_CTS_128<'_, Encrypting>, ARIA_CTS_128<'_, Decrypting>>(
        "ARIA_CBC_CS3_128", _128bit,
    );
    check::<ARIA_CTS_192<'_, Encrypting>, ARIA_CTS_192<'_, Decrypting>>(
        "ARIA_CBC_CS3_192", _192bit,
    );
    check::<ARIA_CTS_256<'_, Encrypting>, ARIA_CTS_256<'_, Decrypting>>(
        "ARIA_CBC_CS3_256", _256bit,
    );

    let mut rng = HashDRBG_SHA512::new_from_os();
    let material =
        KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey).unwrap();
    let key = ARIA128Key::<CBC_CS1>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS1_128<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS1_128<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA128Key::<CBC_CS2>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS2_128<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS2_128<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA128Key::<CBC_CS3>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CTS_128<'_, Encrypting> = enc;
    let _: ARIA_CTS_128<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA128Key::<CTS>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS3_128<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS3_128<'_, Decrypting> = key.create_decryptor(&iv);
    let material =
        KeyMaterial::<24>::from_bytes_as_type(&[0x42; 24], KeyType::SymmetricCipherKey).unwrap();
    let key = ARIA192Key::<CBC_CS1>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS1_192<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS1_192<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA192Key::<CBC_CS2>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS2_192<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS2_192<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA192Key::<CBC_CS3>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CTS_192<'_, Encrypting> = enc;
    let _: ARIA_CTS_192<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA192Key::<CTS>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS3_192<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS3_192<'_, Decrypting> = key.create_decryptor(&iv);
    let material =
        KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::SymmetricCipherKey).unwrap();
    let key = ARIA256Key::<CBC_CS1>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS1_256<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS1_256<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA256Key::<CBC_CS2>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS2_256<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS2_256<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA256Key::<CBC_CS3>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CTS_256<'_, Encrypting> = enc;
    let _: ARIA_CTS_256<'_, Decrypting> = key.create_decryptor(&iv);
    let key = ARIA256Key::<CTS>::from_key_material(&material).unwrap();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: ARIA_CBC_CS3_256<'_, Encrypting> = enc;
    let _: ARIA_CBC_CS3_256<'_, Decrypting> = key.create_decryptor(&iv);
}
