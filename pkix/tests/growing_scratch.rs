//! The builders' `new_vec_backed`, which lengthens a `Vec` of the caller's as it needs,
//! against `new` over a slice long enough.

#![cfg(all(feature = "alloc", feature = "aes", feature = "ecdsa"))]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{Encode, OctetString, encode_to_slice};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, ContentInfo, EnvelopedDataBuilder, SignedDataBuilder,
    SignerIdentifier,
};
use bouncycastle_pkix::operator::DeterministicKeySigner;
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESInputDecryptorProvider, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::x509::{
    BasicConstraints, ExtensionsBuilder, KeyUsage, NameBuilder, oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

fn encoded<T: Encode>(value: &T) -> Vec<u8> {
    let mut out = vec![0u8; value.encoded_len().unwrap()];
    let len = encode_to_slice(value, &mut out).unwrap().len();
    assert_eq!(len, out.len());
    out
}

const LONG: &str = "an organizational unit whose name is long enough that the whole name \
    is longer than the header of a short one allows for, and then some more to be sure of it";
const KEY_ID: [u8; 200] = [0x5A; 200];

fn name(builder: NameBuilder<'_>) -> NameBuilder<'_> {
    builder
        .with_country("AU")
        .with_organization("Example Pty Ltd")
        .with_organizational_unit(LONG)
        .with_common_name("Example")
}

fn extensions(builder: ExtensionsBuilder<'_>) -> ExtensionsBuilder<'_> {
    builder
        .with_basic_constraints(true, BasicConstraints::ca_with_path_len(1))
        .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
        .with_subject_key_identifier(&KEY_ID)
        .with_extended_key_usage(false, &[x509_oid::ID_KP_TIME_STAMPING])
}

/// A name and a set of extensions, each from an empty `Vec` and from one that held
/// something shorter, are the ones the slice form builds; a step's refusal is still
/// `finish`'s error.
#[test]
fn names_and_extensions() {
    let mut fixed = [0u8; 512];
    let expected = encoded(&name(NameBuilder::new(&mut fixed)).finish().unwrap());
    for mut scratch in [Vec::new(), vec![0xFF; 3], vec![0xFF; 4096]] {
        let built = name(NameBuilder::new_vec_backed(&mut scratch)).finish().unwrap();
        assert_eq!(encoded(&built), expected);
    }
    let mut scratch = Vec::new();
    assert!(NameBuilder::new_vec_backed(&mut scratch).with_country("AUS").finish().is_err());
    // A slice that is too short is still refused.
    assert!(name(NameBuilder::new(&mut [0u8; 64])).finish().is_err());

    let mut fixed = [0u8; 512];
    let expected = encoded(&extensions(ExtensionsBuilder::new(&mut fixed)).finish().unwrap());
    for mut scratch in [Vec::new(), vec![0xFF; 3], vec![0xFF; 4096]] {
        let built = extensions(ExtensionsBuilder::new_vec_backed(&mut scratch)).finish().unwrap();
        assert_eq!(encoded(&built), expected);
    }
    assert!(extensions(ExtensionsBuilder::new(&mut [0u8; 64])).finish().is_err());
}

/// Signed-data with eight deterministic signers, named by long key identifiers, from an
/// empty `Vec`: the message the slice form writes.
#[test]
fn signed_data() {
    let mut rng = DefaultRNG::default();
    let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let ids: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 200]).collect();
    let content = [0x5A; 1000];
    let add = |builder: &mut SignedDataBuilder<'_, '_>| {
        for id in &ids {
            let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(id));
            builder.add_signer(&sid, DeterministicKeySigner::new(&sk).unwrap()).unwrap();
        }
    };
    let mut fixed = vec![0u8; 16384];
    let mut builder = SignedDataBuilder::new(&content, &mut fixed);
    add(&mut builder);
    let expected = builder.finish().unwrap();
    for mut scratch in [Vec::new(), vec![0xFF; 3]] {
        let mut builder = SignedDataBuilder::new_vec_backed(&content, &mut scratch);
        add(&mut builder);
        assert_eq!(builder.finish().unwrap(), expected);
    }
}

/// Enveloped-data and authenticated-enveloped-data with eight recipients and content
/// longer than anything a guess would allow, from an empty `Vec`: every recipient opens
/// the message, and the length is the slice form's.
#[test]
fn enveloped_and_authenticated_enveloped_data() {
    let mut rng = DefaultRNG::default();
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    let wrap = AESKeyWrap::<16>::from_key_material(&kek).unwrap();
    let ids: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 200]).collect();
    let provider = AESInputDecryptorProvider::new();

    for len in [0usize, 1, 16, 100_000] {
        let content = vec![0xC3u8; len];
        let mut fixed = vec![0u8; len + 8192];

        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut builder = EnvelopedDataBuilder::new(&mut fixed);
        for id in &ids {
            builder.add_kek_recipient(id, &wrap, &encryptor).unwrap();
        }
        let expected_len = builder.finish(&content, encryptor).unwrap().len();
        let mut scratch = Vec::new();
        let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
        let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch);
        for id in &ids {
            builder.add_kek_recipient(id, &wrap, &encryptor).unwrap();
        }
        let message = builder.finish(&content, encryptor).unwrap();
        assert_eq!(message.len(), expected_len);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.enveloped_data().unwrap();
        for id in &ids {
            let recipient = enveloped.recipient_for_kek(id).unwrap();
            assert_eq!(enveloped.decrypt(&recipient, &wrap, &provider).unwrap(), content);
        }

        let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
        let mut builder = AuthEnvelopedDataBuilder::new(&mut fixed).with_content_type_attribute();
        for id in &ids {
            builder.add_kek_recipient(id, &wrap, &encryptor).unwrap();
        }
        let expected_len = builder.finish(&content, encryptor).unwrap().len();
        let mut scratch = vec![0xFF; 3];
        let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
        let mut builder =
            AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch).with_content_type_attribute();
        for id in &ids {
            builder.add_kek_recipient(id, &wrap, &encryptor).unwrap();
        }
        let message = builder.finish(&content, encryptor).unwrap();
        assert_eq!(message.len(), expected_len);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let enveloped = info.auth_enveloped_data().unwrap();
        for id in &ids {
            let recipient = enveloped.recipient_for_kek(id).unwrap();
            assert_eq!(enveloped.decrypt(&recipient, &wrap, &provider).unwrap(), content);
        }
    }
}
