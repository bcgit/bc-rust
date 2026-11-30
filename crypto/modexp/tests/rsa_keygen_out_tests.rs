//! Key generation into a key the caller holds (`generate_out`), and the refusal of a key that was
//! never filled.

use bouncycastle_core::errors::{
    KEMError, KeyMaterialError, KeyTransportError, RNGError, SignatureError,
};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kdf_params::{KDFParams, KeyLen};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::key_transport_key::KeyTransportDecryptingKey;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, SigningKey,
};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::hkdf::HKDFDescription;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_modexp::rsa::OAEPParams;
use bouncycastle_modexp::rsa::RSAPrivateKey;
use bouncycastle_modexp::rsa::rsa_2048::{
    RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256, RSA2048KEMPrivateKey,
};
use bouncycastle_modexp::rsa::sign_from_hash;
use bouncycastle_rng::DefaultRNG;

/// An RNG that fills the first half of what it is asked for and returns the count it wrote.
struct WritesHalf;

impl RNG for WritesHalf {
    fn add_seed_keymaterial(&mut self, _: &dyn KeyMaterialTrait) -> Result<(), RNGError> {
        Err(RNGError::GenericError("not seedable"))
    }
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::GenericError("not used"))
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.fill(0);
        let half = out.len() / 2;
        out[..half].fill(0xA5);
        Ok(half)
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::GenericError("not used"))
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

const ZEROIZED: KeyMaterialError = KeyMaterialError::ActingOnZeroizedKey;

#[test]
fn signature_key_out_signs_under_both_schemes() {
    let msg = b"signed with a key generated in place";

    let mut sk = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::zeroized();
    KeyPairGenerator::generate_out(&mut DefaultRNG::default(), &mut sk).unwrap();
    let pk = sk.pub_key().unwrap();
    let sig = sk.sign_deterministic(msg, ()).unwrap();
    pk.verify(msg, (), &sig).unwrap();
    assert!(pk.verify(b"other", (), &sig).is_err());

    let mut sk = RSAPrivateKey::<RSA2048_PSS_SHA256>::zeroized();
    KeyPairGenerator::generate_out(&mut DefaultRNG::default(), &mut sk).unwrap();
    let pk = sk.pub_key().unwrap();
    let sig = sk.sign(msg, (), &mut DefaultRNG::default()).unwrap();
    pk.verify(msg, (), &sig).unwrap();
}

#[test]
fn kem_key_out_round_trips_under_rsasve_rsasve_kdf_and_oaep() {
    let mut sk = RSA2048KEMPrivateKey::zeroized();
    RSA2048KEMPrivateKey::generate_out(&mut DefaultRNG::default(), &mut sk).unwrap();
    let pk = sk.pub_key().unwrap();
    let (ct, ss) = pk.encaps(&mut DefaultRNG::default(), RawSharedSecret).unwrap();
    assert_eq!(sk.decaps(&ct, RawSharedSecret).unwrap().ref_to_bytes(), ss.ref_to_bytes());

    let mut sk = RSA2048KEMPrivateKey::zeroized();
    KeyPairGenerator::generate_out(&mut DefaultRNG::default(), &mut sk).unwrap();
    let pk = sk.pub_key().unwrap();
    let hkdf = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&hkdf, b"info", KeyLen::<32>);
    let (ct, ss) = pk.encaps(&mut DefaultRNG::default(), params).unwrap();
    assert_eq!(sk.decaps(&ct, params).unwrap().ref_to_bytes(), ss.ref_to_bytes());

    let params = OAEPParams::<SHA256>::new(b"label");
    let (ct, ss) = pk.encaps(&mut DefaultRNG::default(), params).unwrap();
    let ss: KeyMaterial<32> = ss;
    assert_eq!(sk.decaps(&ct, params).unwrap().ref_to_bytes(), ss.ref_to_bytes());
}

#[test]
fn an_unfilled_signature_key_is_refused() {
    let sk = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::zeroized();
    assert_eq!(sk.pub_key().unwrap_err(), SignatureError::KeyMaterialError(ZEROIZED));
    assert_eq!(
        sk.sign_deterministic(b"message", ()).unwrap_err(),
        SignatureError::KeyMaterialError(ZEROIZED)
    );
    assert!(matches!(
        sk.create_signer_deterministic(()),
        Err(SignatureError::KeyMaterialError(ZEROIZED))
    ));
    assert_eq!(
        sk.components().validate(&mut DefaultRNG::default()),
        Err(SignatureError::KeyMaterialError(ZEROIZED))
    );

    // Refused when the signer is made, before the salt is drawn: an RNG that writes short
    // would otherwise be the error.
    let sk = RSAPrivateKey::<RSA2048_PSS_SHA256>::zeroized();
    assert_eq!(
        sk.sign(b"message", (), &mut WritesHalf).unwrap_err(),
        SignatureError::KeyMaterialError(ZEROIZED)
    );
    assert!(matches!(
        sk.create_signer((), &mut WritesHalf),
        Err(SignatureError::KeyMaterialError(ZEROIZED))
    ));
    assert_eq!(
        sign_from_hash(&sk, &[0x11; 32], &mut WritesHalf),
        Err(SignatureError::KeyMaterialError(ZEROIZED))
    );
}

#[test]
fn an_unfilled_kem_key_is_refused() {
    let sk = RSA2048KEMPrivateKey::zeroized();
    let ct = [0x01u8; 256];
    assert!(matches!(sk.pub_key(), Err(KEMError::KeyMaterialError(ZEROIZED))));
    assert!(matches!(sk.decaps(&ct, RawSharedSecret), Err(KEMError::KeyMaterialError(ZEROIZED))));

    let hkdf = HKDFDescription::<SHA256>::new();
    let params = KDFParams::new(&hkdf, b"info", KeyLen::<32>);
    assert!(matches!(sk.decaps(&ct, params), Err(KEMError::KeyMaterialError(ZEROIZED))));

    let params = OAEPParams::<SHA256>::new(b"label");
    let r: Result<KeyMaterial<32>, KEMError> = sk.decaps(&ct, params);
    assert!(matches!(r, Err(KEMError::KeyMaterialError(ZEROIZED))));
    let mut key = bouncycastle_core::key_material::Secret::<[u8; 32]>::new();
    key.fill(0xEE);
    assert!(matches!(
        sk.recover_out(&ct, params, &mut key),
        Err(KeyTransportError::KeyMaterialError(ZEROIZED))
    ));
    assert_eq!(*key, [0u8; 32], "nothing stale is left when the key is refused");
    assert!(matches!(
        sk.recover::<32>(&ct, params),
        Err(KeyTransportError::KeyMaterialError(ZEROIZED))
    ));
}

/// A failed generation leaves the key zeroized, even one that held a key before.
#[test]
fn a_failed_generation_leaves_the_key_unfilled() {
    let mut sk = RSAPrivateKey::<RSA2048_PSS_SHA256>::zeroized();
    KeyPairGenerator::generate_out(&mut DefaultRNG::default(), &mut sk).unwrap();
    assert!(matches!(
        KeyPairGenerator::generate_out(&mut WritesHalf, &mut sk),
        Err(SignatureError::RNGError(_))
    ));
    assert_eq!(sk.pub_key().unwrap_err(), SignatureError::KeyMaterialError(ZEROIZED));

    let mut sk = RSA2048KEMPrivateKey::zeroized();
    RSA2048KEMPrivateKey::generate_out(&mut DefaultRNG::default(), &mut sk).unwrap();
    assert!(matches!(
        RSA2048KEMPrivateKey::generate_out(&mut WritesHalf, &mut sk),
        Err(KEMError::RNGError(_))
    ));
    assert!(matches!(sk.pub_key(), Err(KEMError::KeyMaterialError(ZEROIZED))));
}
