//! The aliases for the usual key lengths name the generic operators at 16 and 32 octets,
//! and are made without a length being written.

#![cfg(all(feature = "aes", feature = "ecdh", feature = "mlkem", feature = "pbe"))]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::x25519::{X25519, X25519PrivateKey};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AES128_GCMOutputEncryptor, AES128KeyWrap, AES128OutputEncryptor,
    AES256_GCMOutputEncryptor, AES256KeyWrap, AES256OutputEncryptor, AESKeyWrap, AESMode,
    AESOutputEncryptor,
};
use bouncycastle_pkix::operator::ecdh::{
    ECDH_AES128KeyWrapper, ECDH_AES256KeyWrapper, ECDHKeyWrapper,
};
use bouncycastle_pkix::operator::kem::{
    KEM_AES128KeyWrapper, KEM_AES256KeyWrapper, KEM_AESKeyWrapper,
};
use bouncycastle_pkix::operator::mac::MIN_ITERATIONS;
use bouncycastle_pkix::operator::pbe::{
    PBKDF2_AES128KeyWrapper, PBKDF2_AES256KeyWrapper, PBKDF2_AESKeyWrapper,
    PBKDF2_PWRI_KEK_AES128KeyWrapper, PBKDF2_PWRI_KEK_AES256KeyWrapper, PBKDF2_PWRI_KEKKeyWrapper,
};
use bouncycastle_pkix::operator::xdh::{
    XDH_AES128KeyWrapper, XDH_AES256KeyWrapper, XDH_HKDF, XDHKeyWrapper,
};
use bouncycastle_pkix::operator::{
    KEMKeyWrapper, KeyAgreeKeyWrapper, KeyWrapper, OutputAEADEncryptor, OutputEncryptor, Password,
    oid,
};
use bouncycastle_pqc::mlkem::MLKEM768PrivateKey;
use bouncycastle_rng::DefaultRNG;

#[test]
fn the_content_encryptors() {
    let mut rng = DefaultRNG::default();
    let aes128: AESOutputEncryptor<16> =
        AES128OutputEncryptor::new(AESMode::CBC, &mut rng).unwrap();
    assert_eq!(aes128.algorithm_identifier().algorithm, oid::ID_AES128_CBC);
    let aes256: AESOutputEncryptor<32> =
        AES256OutputEncryptor::new(AESMode::CBC, &mut rng).unwrap();
    assert_eq!(aes256.algorithm_identifier().algorithm, oid::ID_AES256_CBC);
    let gcm128: AES_GCMOutputEncryptor<16> = AES128_GCMOutputEncryptor::new(&mut rng).unwrap();
    assert_eq!(gcm128.algorithm_identifier().algorithm, oid::ID_AES128_GCM);
    let gcm256: AES_GCMOutputEncryptor<32> = AES256_GCMOutputEncryptor::new(&mut rng).unwrap();
    assert_eq!(gcm256.algorithm_identifier().algorithm, oid::ID_AES256_GCM);
}

#[test]
fn the_key_wrappers() {
    let mut rng = DefaultRNG::default();
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    let wrap128: AESKeyWrap<16> = AES128KeyWrap::from_key_material(&kek).unwrap();
    assert_eq!(wrap128.algorithm_identifier().algorithm, oid::ID_AES128_WRAP);
    let kek = KeyMaterial::<32>::from_bytes_as_type(&[7; 32], KeyType::SymmetricCipherKey).unwrap();
    let wrap256: AESKeyWrap<32> = AES256KeyWrap::from_key_material(&kek).unwrap();
    assert_eq!(wrap256.algorithm_identifier().algorithm, oid::ID_AES256_WRAP);

    let (kem_pk, _) = MLKEM768PrivateKey::generate(&mut rng).unwrap();
    let kem128: KEM_AESKeyWrapper<'_, '_, _, SHA256, 16> =
        KEM_AES128KeyWrapper::<_, SHA256>::new(&kem_pk);
    assert_eq!(kem128.wrap_algorithm().algorithm, oid::ID_AES128_WRAP);
    let kem256: KEM_AESKeyWrapper<'_, '_, _, SHA256, 32> =
        KEM_AES256KeyWrapper::<_, SHA256>::new(&kem_pk);
    assert_eq!(kem256.wrap_algorithm().algorithm, oid::ID_AES256_WRAP);

    let (ec_pk, _) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let ecdh128: ECDHKeyWrapper<'_, P256, SHA256, 16> =
        ECDH_AES128KeyWrapper::<_, SHA256>::new(&ec_pk);
    assert_eq!(ecdh128.wrapped_len(16), 24);
    let ecdh256: ECDHKeyWrapper<'_, P256, SHA256, 32> =
        ECDH_AES256KeyWrapper::<_, SHA256>::new(&ec_pk);
    assert_eq!(ecdh256.wrapped_len(32), 40);

    let (x_pk, _) = X25519PrivateKey::generate(&mut rng).unwrap();
    let _: XDHKeyWrapper<'_, X25519, XDH_HKDF<SHA256>, 16> =
        XDH_AES128KeyWrapper::<X25519, XDH_HKDF<SHA256>>::new(&x_pk);
    let _: XDHKeyWrapper<'_, X25519, XDH_HKDF<SHA256>, 32> =
        XDH_AES256KeyWrapper::<X25519, XDH_HKDF<SHA256>>::new(&x_pk);

    let pw = Password::from_bytes(b"a longer pass phrase").unwrap();
    let mut scratch = [0u8; 64];
    let _: PBKDF2_AESKeyWrapper<'_, SHA256, 16> =
        PBKDF2_AES128KeyWrapper::<SHA256>::new(&pw, &[1; 8], MIN_ITERATIONS, &mut scratch).unwrap();
    let _: PBKDF2_AESKeyWrapper<'_, SHA256, 32> =
        PBKDF2_AES256KeyWrapper::<SHA256>::new(&pw, &[1; 8], MIN_ITERATIONS, &mut scratch).unwrap();
    let _: PBKDF2_PWRI_KEKKeyWrapper<'_, SHA256, 16> =
        PBKDF2_PWRI_KEK_AES128KeyWrapper::<SHA256>::new(&pw, &[1; 8], MIN_ITERATIONS, &mut scratch)
            .unwrap();
    let _: PBKDF2_PWRI_KEKKeyWrapper<'_, SHA256, 32> =
        PBKDF2_PWRI_KEK_AES256KeyWrapper::<SHA256>::new(&pw, &[1; 8], MIN_ITERATIONS, &mut scratch)
            .unwrap();
}
