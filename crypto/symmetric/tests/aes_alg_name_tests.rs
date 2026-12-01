//! What each public AES alias is: the algorithm it reports and the type it resolves to.
//!
//! The direction and the padding are type parameters of one algorithm, not different algorithms,
//! so every combination of them must report the same name, and so must every CCM frame.

use bouncycastle_core::hazmat::Mode;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::Algorithm;
use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::aes::hazmat::{AES_ECB_128, AES_ECB_192, AES_ECB_256, AES128Internal};
use bouncycastle_symmetric::aes::{
    AES_CBC_128, AES_CBC_192, AES_CBC_256, AES_CCM_128, AES_CCM_192, AES_CCM_256, AES_CFB_128,
    AES_CFB_192, AES_CFB_256, AES_CFB8_128, AES_CFB8_192, AES_CFB8_256, AES_CMAC_128, AES_CMAC_192,
    AES_CMAC_256, AES_CTR_128, AES_CTR_192, AES_CTR_256, AES_GCM_128, AES_GCM_192, AES_GCM_256,
    AES_GMAC_128, AES_GMAC_192, AES_GMAC_256, AES_KW_128, AES_KW_192, AES_KW_256, AES_KW_INV_128,
    AES_KW_INV_192, AES_KW_INV_256, AES_KWP_128, AES_KWP_192, AES_KWP_256, AES_KWP_INV_128,
    AES_KWP_INV_192, AES_KWP_INV_256, AES_OFB_128, AES_OFB_192, AES_OFB_256, AES128Key,
};
use bouncycastle_symmetric::aes::{
    AES_CBC_CS1_128, AES_CBC_CS1_192, AES_CBC_CS1_256, AES_CBC_CS2_128, AES_CBC_CS2_192,
    AES_CBC_CS2_256, AES_CBC_CS3_128, AES_CBC_CS3_192, AES_CBC_CS3_256, AES_CTS_128, AES_CTS_192,
    AES_CTS_256,
};
use bouncycastle_symmetric::modes::hazmat::ecb::{ECB, ECBWorker};
use bouncycastle_symmetric::modes::{
    CBC, CBC_CS1, CBC_CS2, CBC_CS3, CBCWorker, CTS, GCMWorker, OFB, OFBWorker,
};
use bouncycastle_symmetric::modes::{CCM_NONCE_LEN, CCM_TAG_LEN};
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
    type Enc<'k> = AES_CBC_128<'k, Encrypting, NoPadding>;
    assert_eq!(Enc::ALG_NAME, "AES_CBC_128");
    assert_eq!(Enc::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);

    use SecurityStrength::*;
    check::<AES_CBC_128<'_, Encrypting, NoPadding>, AES_CBC_128<'_, Decrypting, NoPadding>>(
        "AES_CBC_128", _128bit,
    );
    check::<AES_CBC_128<'_, Encrypting, PKCS7>, AES_CBC_128<'_, Decrypting, PKCS7>>(
        "AES_CBC_128", _128bit,
    );
    check::<AES_CBC_192<'_, Encrypting, NoPadding>, AES_CBC_192<'_, Decrypting, NoPadding>>(
        "AES_CBC_192", _192bit,
    );
    check::<AES_CBC_192<'_, Encrypting, PKCS7>, AES_CBC_192<'_, Decrypting, PKCS7>>(
        "AES_CBC_192", _192bit,
    );
    check::<AES_CBC_256<'_, Encrypting, NoPadding>, AES_CBC_256<'_, Decrypting, NoPadding>>(
        "AES_CBC_256", _256bit,
    );
    check::<AES_CBC_256<'_, Encrypting, PKCS7>, AES_CBC_256<'_, Decrypting, PKCS7>>(
        "AES_CBC_256", _256bit,
    );
}

#[test]
fn ecb() {
    use SecurityStrength::*;
    check::<AES_ECB_128<'_, Encrypting, NoPadding>, AES_ECB_128<'_, Decrypting, NoPadding>>(
        "AES_ECB_128", _128bit,
    );
    check::<AES_ECB_128<'_, Encrypting, PKCS7>, AES_ECB_128<'_, Decrypting, PKCS7>>(
        "AES_ECB_128", _128bit,
    );
    check::<AES_ECB_192<'_, Encrypting, NoPadding>, AES_ECB_192<'_, Decrypting, NoPadding>>(
        "AES_ECB_192", _192bit,
    );
    check::<AES_ECB_192<'_, Encrypting, PKCS7>, AES_ECB_192<'_, Decrypting, PKCS7>>(
        "AES_ECB_192", _192bit,
    );
    check::<AES_ECB_256<'_, Encrypting, NoPadding>, AES_ECB_256<'_, Decrypting, NoPadding>>(
        "AES_ECB_256", _256bit,
    );
    check::<AES_ECB_256<'_, Encrypting, PKCS7>, AES_ECB_256<'_, Decrypting, PKCS7>>(
        "AES_ECB_256", _256bit,
    );
}

#[test]
fn cfb_cfb8_ctr() {
    use SecurityStrength::*;
    check::<AES_CFB_128<'_, Encrypting>, AES_CFB_128<'_, Decrypting>>("AES_CFB_128", _128bit);
    check::<AES_CFB_192<'_, Encrypting>, AES_CFB_192<'_, Decrypting>>("AES_CFB_192", _192bit);
    check::<AES_CFB_256<'_, Encrypting>, AES_CFB_256<'_, Decrypting>>("AES_CFB_256", _256bit);

    check::<AES_CFB8_128<'_, Encrypting>, AES_CFB8_128<'_, Decrypting>>("AES_CFB8_128", _128bit);
    check::<AES_CFB8_192<'_, Encrypting>, AES_CFB8_192<'_, Decrypting>>("AES_CFB8_192", _192bit);
    check::<AES_CFB8_256<'_, Encrypting>, AES_CFB8_256<'_, Decrypting>>("AES_CFB8_256", _256bit);

    check::<AES_CTR_128<'_, Encrypting>, AES_CTR_128<'_, Decrypting>>("AES_CTR_128", _128bit);
    check::<AES_CTR_192<'_, Encrypting>, AES_CTR_192<'_, Decrypting>>("AES_CTR_192", _192bit);
    check::<AES_CTR_256<'_, Encrypting>, AES_CTR_256<'_, Decrypting>>("AES_CTR_256", _256bit);
}

#[test]
fn ofb() {
    use SecurityStrength::*;
    check::<AES_OFB_128<'_, Encrypting>, AES_OFB_128<'_, Decrypting>>("AES_OFB_128", _128bit);
    check::<AES_OFB_192<'_, Encrypting>, AES_OFB_192<'_, Decrypting>>("AES_OFB_192", _192bit);
    check::<AES_OFB_256<'_, Encrypting>, AES_OFB_256<'_, Decrypting>>("AES_OFB_256", _256bit);
}

#[test]
fn gcm() {
    type Enc<'k> = AES_GCM_128<'k, Encrypting>;
    assert_eq!(Enc::ALG_NAME, "AES_GCM_128");
    assert_eq!(Enc::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);

    use SecurityStrength::*;
    check::<AES_GCM_128<'_, Encrypting>, AES_GCM_128<'_, Decrypting>>("AES_GCM_128", _128bit);
    check::<AES_GCM_192<'_, Encrypting>, AES_GCM_192<'_, Decrypting>>("AES_GCM_192", _192bit);
    check::<AES_GCM_256<'_, Encrypting>, AES_GCM_256<'_, Decrypting>>("AES_GCM_256", _256bit);
}

#[test]
fn ccm() {
    use SecurityStrength::*;
    const N: usize = CCM_NONCE_LEN;
    const T: usize = CCM_TAG_LEN;
    // The nonce and tag lengths are parameters too, not part of the name.
    check::<AES_CCM_128<'_, Encrypting, 7, 4, 16, 32>, AES_CCM_128<'_, Decrypting, 7, 4, 16, 32>>(
        "AES_CCM_128", _128bit,
    );
    check::<AES_CCM_128<'_, Encrypting, N, T, 16, 32>, AES_CCM_128<'_, Decrypting, N, T, 16, 32>>(
        "AES_CCM_128", _128bit,
    );
    check::<AES_CCM_192<'_, Encrypting, N, T, 16, 32>, AES_CCM_192<'_, Decrypting, N, T, 16, 32>>(
        "AES_CCM_192", _192bit,
    );
    check::<AES_CCM_256<'_, Encrypting, N, T, 16, 32>, AES_CCM_256<'_, Decrypting, N, T, 16, 32>>(
        "AES_CCM_256", _256bit,
    );
}

#[test]
fn gmac() {
    use SecurityStrength::*;
    check::<AES_GMAC_128<'_, Encrypting>, AES_GMAC_128<'_, Decrypting>>("AES_GMAC_128", _128bit);
    check::<AES_GMAC_192<'_, Encrypting>, AES_GMAC_192<'_, Decrypting>>("AES_GMAC_192", _192bit);
    check::<AES_GMAC_256<'_, Encrypting>, AES_GMAC_256<'_, Decrypting>>("AES_GMAC_256", _256bit);
}

#[test]
fn cmac() {
    use SecurityStrength::*;
    check::<AES_CMAC_128<'_, Encrypting>, AES_CMAC_128<'_, Decrypting>>("AES_CMAC_128", _128bit);
    check::<AES_CMAC_192<'_, Encrypting>, AES_CMAC_192<'_, Decrypting>>("AES_CMAC_192", _192bit);
    check::<AES_CMAC_256<'_, Encrypting>, AES_CMAC_256<'_, Decrypting>>("AES_CMAC_256", _256bit);
}

/// A key wrap's two directions report the one name and strength.
#[test]
fn kw_kwp() {
    use SecurityStrength::*;
    fn check<Enc: Algorithm, Dec: Algorithm>(name: &str, strength: SecurityStrength) {
        assert_eq!((Enc::ALG_NAME, Enc::MAX_SECURITY_STRENGTH), (name, strength));
        assert_eq!((Dec::ALG_NAME, Dec::MAX_SECURITY_STRENGTH), (name, strength));
    }
    check::<AES_KW_128<'_, Encrypting>, AES_KW_128<'_, Decrypting>>("AES_KW_128", _128bit);
    check::<AES_KW_192<'_, Encrypting>, AES_KW_192<'_, Decrypting>>("AES_KW_192", _192bit);
    check::<AES_KW_256<'_, Encrypting>, AES_KW_256<'_, Decrypting>>("AES_KW_256", _256bit);
    check::<AES_KWP_128<'_, Encrypting>, AES_KWP_128<'_, Decrypting>>("AES_KWP_128", _128bit);
    check::<AES_KWP_192<'_, Encrypting>, AES_KWP_192<'_, Decrypting>>("AES_KWP_192", _192bit);
    check::<AES_KWP_256<'_, Encrypting>, AES_KWP_256<'_, Decrypting>>("AES_KWP_256", _256bit);
    check::<AES_KW_INV_128<'_, Encrypting>, AES_KW_INV_128<'_, Decrypting>>(
        "AES_KW_INV_128", _128bit,
    );
    check::<AES_KW_INV_192<'_, Encrypting>, AES_KW_INV_192<'_, Decrypting>>(
        "AES_KW_INV_192", _192bit,
    );
    check::<AES_KW_INV_256<'_, Encrypting>, AES_KW_INV_256<'_, Decrypting>>(
        "AES_KW_INV_256", _256bit,
    );
    check::<AES_KWP_INV_128<'_, Encrypting>, AES_KWP_INV_128<'_, Decrypting>>(
        "AES_KWP_INV_128", _128bit,
    );
    check::<AES_KWP_INV_192<'_, Encrypting>, AES_KWP_INV_192<'_, Decrypting>>(
        "AES_KWP_INV_192", _192bit,
    );
    check::<AES_KWP_INV_256<'_, Encrypting>, AES_KWP_INV_256<'_, Decrypting>>(
        "AES_KWP_INV_256", _256bit,
    );
}

fn key_for<M: Mode<AES128Internal>>() -> AES128Key<M> {
    let key = KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey)
        .expect("a 16-byte symmetric cipher key");
    AES128Key::from_key_material(&key).expect("a valid key")
}

/// The aliases must resolve to exactly the types they claim to, at both directions, and be what
/// the keys hand out.
///
/// A type alias that quietly resolved to something else -- the wrong padding, the wrong direction,
/// the wrong key length -- would still compile everywhere it is used, so this pins the projection
/// itself by asserting the layouts coincide with the fully spelled-out types. ECB's projection
/// carries `INIT_DATA_LEN = 0` where CBC's carries 16.
#[test]
fn the_aliases_name_the_expected_types() {
    assert_eq!(
        size_of::<AES_CBC_128<'_, Encrypting, PKCS7>>(),
        size_of::<
            PaddedBlockCipherEncryptor<
                CBCWorker<'_, AES128Internal, Encrypting, 16>,
                PKCS7,
                16,
                16,
            >,
        >()
    );
    assert_eq!(
        size_of::<AES_CBC_128<'_, Decrypting, PKCS7>>(),
        size_of::<
            PaddedBlockCipherDecryptor<
                CBCWorker<'_, AES128Internal, Decrypting, 16>,
                PKCS7,
                16,
                16,
            >,
        >()
    );
    // The two directions are genuinely different types, so the encryptor and the decryptor do not
    // have to agree in size -- and here they do not, which is itself evidence the projection
    // selected two different adapters rather than one.
    assert_ne!(
        size_of::<AES_CBC_128<'_, Encrypting, PKCS7>>(),
        size_of::<AES_CBC_128<'_, Decrypting, PKCS7>>()
    );

    assert_eq!(
        size_of::<AES_ECB_128<'_, Encrypting, PKCS7>>(),
        size_of::<
            PaddedBlockCipherEncryptor<ECBWorker<'_, AES128Internal, Encrypting, 16>, PKCS7, 0, 16>,
        >()
    );
    assert_eq!(
        size_of::<AES_ECB_128<'_, Decrypting, PKCS7>>(),
        size_of::<
            PaddedBlockCipherDecryptor<ECBWorker<'_, AES128Internal, Decrypting, 16>, PKCS7, 0, 16>,
        >()
    );

    assert_eq!(
        size_of::<AES_GCM_128<'_, Encrypting>>(),
        size_of::<GCMWorker<'_, AES128Internal, Encrypting, 16>>()
    );
    assert_eq!(
        size_of::<AES_GCM_128<'_, Decrypting>>(),
        size_of::<GCMWorker<'_, AES128Internal, Decrypting, 16>>()
    );

    // ...and the keys hand out exactly those types.
    let mut rng = HashDRBG_SHA512::new_from_os();
    let key = key_for::<CBC<PKCS7>>();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: AES_CBC_128<'_, Encrypting, PKCS7> = enc;
    let _: AES_CBC_128<'_, Decrypting, PKCS7> = key.create_decryptor(&iv);
    let key = key_for::<ECB<PKCS7>>();
    let (no_iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: AES_ECB_128<'_, Encrypting, PKCS7> = enc;
    let _: AES_ECB_128<'_, Decrypting, PKCS7> = key.create_decryptor(&no_iv);
    assert_eq!(
        size_of::<AES_OFB_128<'_, Encrypting>>(),
        size_of::<OFBWorker<'_, AES128Internal, Encrypting, 16>>()
    );
    let key = key_for::<OFB>();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: AES_OFB_128<'_, Encrypting> = enc;
    let _: AES_OFB_128<'_, Decrypting> = key.create_decryptor(&iv);
}

/// A key reports the algorithm of its mode over its permutation: the name its workers carry,
/// and for GCM-SIV, which has no worker, the only place the name is.
#[test]
fn keys_report_their_algorithm() {
    use bouncycastle_symmetric::aes::{AES192Key, AES256Key};
    use bouncycastle_symmetric::modes::{CMAC, GCM, GCM_SIV};

    assert_eq!(<AES128Key<GCM> as Algorithm>::ALG_NAME, "AES_GCM_128");
    assert_eq!(
        <AES128Key<GCM> as Algorithm>::ALG_NAME,
        <AES_GCM_128<Encrypting> as Algorithm>::ALG_NAME
    );
    assert_eq!(<AES192Key<CBC<PKCS7>> as Algorithm>::ALG_NAME, "AES_CBC_192");
    assert_eq!(<AES256Key<CMAC<16>> as Algorithm>::ALG_NAME, "AES_CMAC_256");
    assert_eq!(<AES128Key<GCM_SIV> as Algorithm>::ALG_NAME, "AES_GCM_SIV_128");
    assert_eq!(<AES256Key<GCM_SIV> as Algorithm>::ALG_NAME, "AES_GCM_SIV_256");

    assert_eq!(<AES128Key<GCM> as Algorithm>::MAX_SECURITY_STRENGTH, SecurityStrength::_128bit);
    assert_eq!(<AES192Key<GCM> as Algorithm>::MAX_SECURITY_STRENGTH, SecurityStrength::_192bit);
    assert_eq!(<AES256Key<GCM_SIV> as Algorithm>::MAX_SECURITY_STRENGTH, SecurityStrength::_256bit);
}

/// Each variant reports its NIST name at each key length, and `CTS`, which is CBC-CS3, reports
/// CBC-CS3's, through the worker aliases and the keys alike.
#[test]
fn cbc_cs() {
    use SecurityStrength::*;
    check::<AES_CBC_CS1_128<'_, Encrypting>, AES_CBC_CS1_128<'_, Decrypting>>(
        "AES_CBC_CS1_128", _128bit,
    );
    check::<AES_CBC_CS1_192<'_, Encrypting>, AES_CBC_CS1_192<'_, Decrypting>>(
        "AES_CBC_CS1_192", _192bit,
    );
    check::<AES_CBC_CS1_256<'_, Encrypting>, AES_CBC_CS1_256<'_, Decrypting>>(
        "AES_CBC_CS1_256", _256bit,
    );
    check::<AES_CBC_CS2_128<'_, Encrypting>, AES_CBC_CS2_128<'_, Decrypting>>(
        "AES_CBC_CS2_128", _128bit,
    );
    check::<AES_CBC_CS2_192<'_, Encrypting>, AES_CBC_CS2_192<'_, Decrypting>>(
        "AES_CBC_CS2_192", _192bit,
    );
    check::<AES_CBC_CS2_256<'_, Encrypting>, AES_CBC_CS2_256<'_, Decrypting>>(
        "AES_CBC_CS2_256", _256bit,
    );
    check::<AES_CBC_CS3_128<'_, Encrypting>, AES_CBC_CS3_128<'_, Decrypting>>(
        "AES_CBC_CS3_128", _128bit,
    );
    check::<AES_CBC_CS3_192<'_, Encrypting>, AES_CBC_CS3_192<'_, Decrypting>>(
        "AES_CBC_CS3_192", _192bit,
    );
    check::<AES_CBC_CS3_256<'_, Encrypting>, AES_CBC_CS3_256<'_, Decrypting>>(
        "AES_CBC_CS3_256", _256bit,
    );
    check::<AES_CTS_128<'_, Encrypting>, AES_CTS_128<'_, Decrypting>>("AES_CBC_CS3_128", _128bit);
    check::<AES_CTS_192<'_, Encrypting>, AES_CTS_192<'_, Decrypting>>("AES_CBC_CS3_192", _192bit);
    check::<AES_CTS_256<'_, Encrypting>, AES_CTS_256<'_, Decrypting>>("AES_CBC_CS3_256", _256bit);

    use bouncycastle_symmetric::aes::{AES192Key, AES256Key};
    assert_eq!(<AES128Key<CBC_CS1> as Algorithm>::ALG_NAME, "AES_CBC_CS1_128");
    assert_eq!(<AES192Key<CBC_CS2> as Algorithm>::ALG_NAME, "AES_CBC_CS2_192");
    assert_eq!(<AES256Key<CBC_CS3> as Algorithm>::ALG_NAME, "AES_CBC_CS3_256");
    assert_eq!(<AES128Key<CTS> as Algorithm>::ALG_NAME, "AES_CBC_CS3_128");
    assert_eq!(<CBC_CS1 as Mode<AES128Internal>>::KEY_TYPE, KeyType::SymmetricCipherKey);
    assert_eq!(<CTS as Mode<AES128Internal>>::ALG_NAME, "AES_CBC_CS3_128");
}

/// `CTS` is not a fourth mode but CBC-CS3 under another name: one type at the mode type, the key and
/// the worker alias, and the keys hand out exactly the aliased workers.
#[test]
fn cts_is_cbc_cs3() {
    use core::marker::PhantomData;
    fn same<T>(_: PhantomData<T>, _: PhantomData<T>) {}
    same(PhantomData::<CTS>, PhantomData::<CBC_CS3>);
    same(PhantomData::<AES128Key<CTS>>, PhantomData::<AES128Key<CBC_CS3>>);
    same(
        PhantomData::<AES_CTS_128<'static, Encrypting>>,
        PhantomData::<AES_CBC_CS3_128<'static, Encrypting>>,
    );
    same(
        PhantomData::<AES_CTS_256<'static, Decrypting>>,
        PhantomData::<AES_CBC_CS3_256<'static, Decrypting>>,
    );

    let mut rng = HashDRBG_SHA512::new_from_os();
    let key = key_for::<CTS>();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: AES_CBC_CS3_128<'_, Encrypting> = enc;
    let _: AES_CTS_128<'_, Decrypting> = key.create_decryptor(&iv);
    let key = key_for::<CBC_CS1>();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: AES_CBC_CS1_128<'_, Encrypting> = enc;
    let _: AES_CBC_CS1_128<'_, Decrypting> = key.create_decryptor(&iv);
    let key = key_for::<CBC_CS2>();
    let (iv, enc) = key.create_encryptor(&mut rng).unwrap();
    let _: AES_CBC_CS2_128<'_, Encrypting> = enc;
    let _: AES_CBC_CS2_128<'_, Decrypting> = key.create_decryptor(&iv);
}
