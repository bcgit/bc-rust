//! A key unwrapper that fails leaves nothing in the buffer it was to write the key to.
#![cfg(feature = "ecdh")]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_ec::P256;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::cms::oid::ID_DATA;
use bouncycastle_pkix::operator::aes::AESKeyWrap;
use bouncycastle_pkix::operator::key_agree::KeyAgreeRecipientKeyUnwrapper;
use bouncycastle_pkix::operator::oid::{ID_AES128_WRAP, ID_AES256_WRAP};
use bouncycastle_pkix::operator::{KeyAgreeEncryptedKey, KeyAgreeKeyUnwrapper, KeyUnwrapper};
use bouncycastle_pkix::x509::AlgorithmIdentifier;
use bouncycastle_rng::DefaultRNG;

const STALE: [u8; 40] = [0xA5; 40];

#[test]
fn the_aes_key_wrap_clears_its_output_when_it_refuses() {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    let key_wrap = AESKeyWrap::<16>::from_key_material(&kek).unwrap();
    let (aes128, aes256) =
        (AlgorithmIdentifier::new(ID_AES128_WRAP), AlgorithmIdentifier::new(ID_AES256_WRAP));

    // Another key length's identifier, before the cipher is reached.
    let mut out = STALE;
    assert_eq!(key_wrap.unwrap_out(&aes256, &[0; 24], &mut out), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(out, [0; 40]);

    // A value the key did not wrap, and one that is not a wrapped key's length.
    for wrapped in [&[0u8; 24][..], &[0u8; 23][..]] {
        let mut out = STALE;
        assert!(key_wrap.unwrap_out(&aes128, wrapped, &mut out).is_err());
        assert_eq!(out, [0; 40]);
    }
}

#[test]
fn the_key_agreement_unwrapper_clears_its_output_when_it_refuses() {
    let mut rng = DefaultRNG::default();
    let (_, sk) = ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap();
    let unwrapper = KeyAgreeRecipientKeyUnwrapper::new(&sk);
    let originator = AlgorithmIdentifier::new(ID_DATA);
    let key_encryption = AlgorithmIdentifier::new(ID_DATA);

    // A key-encryption algorithm that is no key agreement scheme, refused before the key
    // is used.
    let encrypted = KeyAgreeEncryptedKey {
        originator_algorithm: &originator,
        originator_public_key: &[4; 65],
        ukm: None,
        key_encryption_algorithm: &key_encryption,
        encrypted_key: &[0; 24],
    };
    let mut out = STALE;
    assert!(unwrapper.unwrap_out(&encrypted, &mut out).is_err());
    assert_eq!(out, [0; 40]);
}
