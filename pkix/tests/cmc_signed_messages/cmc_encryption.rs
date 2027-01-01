//! RFC 10002 Section 5: a Full PKI Request encrypted, without a signature outside the
//! encryption (option 1) and with one (option 2), in EnvelopedData and in AuthEnvelopedData.
#![cfg(all(feature = "aes", feature = "ecdsa", feature = "alloc"))]

use super::cmc_cms_common;

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_pkix::cmc::{CMCError, CertificateSignedRequest, oid};
use bouncycastle_pkix::cms::{
    AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedDataBuilder, SignedData,
    SignedDataBuilder, oid as cms_oid,
};
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::operator::aes::{
    AES128KeyWrap, AES128OutputEncryptor, AES256_GCMOutputEncryptor, AESMode,
};
use bouncycastle_pkix::x509::Certificate;
use bouncycastle_rng::DefaultRNG;

use cmc_cms_common::{Key, by_name, pki_data};

#[test]
fn a_request_in_each_of_the_three_arrangements() {
    let mut rng = DefaultRNG::default();
    let (client, outer) = (Key::new(), Key::new());
    let (client_der, outer_der) = (client.certificate("client", 1), outer.certificate("RA", 2));
    let client_cert = [Certificate::from_der(&client_der).unwrap()];
    let outer_cert = Certificate::from_der(&outer_der).unwrap();
    let kek = KeyMaterial::<16>::from_rng_as_type(&mut rng, 16, KeyType::SymmetricCipherKey);
    let wrap = AES128KeyWrap::from_key_material(&kek.unwrap()).unwrap();

    let content = pki_data(&[&client.pkcs10(None)], &[]);
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(&content, &mut scratch)
        .with_content_type(oid::ID_CCT_PKI_DATA);
    builder.add_signer(&by_name(&client_cert[0]), client.signer()).unwrap();
    let normal = builder.finish().unwrap();
    // "the nested content type is id-SignedData": what is encrypted is the SignedData itself.
    let normal = ContentInfo::from_ber(&normal, &mut []).unwrap();
    let inner = normal.content.raw();

    let encryptor = AES128OutputEncryptor::new(AESMode::CBC, &mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = EnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor)
        .with_content_type(cms_oid::ID_SIGNED_DATA);
    builder.add_kek_recipient(b"ca", &wrap, &mut rng).unwrap();
    let enveloped = builder.finish(inner).unwrap();

    let encryptor = AES256_GCMOutputEncryptor::new(&mut rng).unwrap();
    let mut scratch = Vec::new();
    let mut builder = AuthEnvelopedDataBuilder::new_vec_backed(&mut scratch, encryptor)
        .with_content_type(cms_oid::ID_SIGNED_DATA);
    builder.add_kek_recipient(b"ca", &wrap, &mut rng).unwrap();
    let auth_enveloped = builder.finish(inner).unwrap();

    let read = |message: &[u8]| {
        let info = ContentInfo::from_ber(message, &mut []).unwrap();
        let signed_data = match &info.content_type {
            id if *id == cms_oid::ID_SIGNED_DATA => info.content.raw().to_vec(),
            id if *id == cms_oid::ID_ENVELOPED_DATA => {
                let data = info.enveloped_data().unwrap();
                assert_eq!(data.encrypted_content_info.content_type, cms_oid::ID_SIGNED_DATA);
                data.decrypt(&data.recipient_for_kek(b"ca").unwrap(), &wrap).unwrap()
            }
            _ => {
                let data = info.auth_enveloped_data().unwrap();
                data.decrypt(&data.recipient_for_kek(b"ca").unwrap(), &wrap).unwrap()
            }
        };
        let signed_data = SignedData::from_ber(&signed_data, &mut []).unwrap();
        let provider = AnyKeyVerifierProvider::from_spki;
        let verified = CertificateSignedRequest::verify(&signed_data, &client_cert, provider);
        verified.map(|verified| verified.content().to_vec())
    };
    let normal_der = bouncycastle_pkix::asn1::encode_to_vec(&normal).unwrap();
    for message in [&normal_der, &enveloped, &auth_enveloped] {
        assert_eq!(read(message), Ok(content.clone()));
    }

    for message in [&enveloped, &auth_enveloped] {
        let option_1 = ContentInfo::from_ber(message, &mut []).unwrap();
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(option_1.content.raw(), &mut scratch)
            .with_content_type(option_1.content_type.clone());
        builder.add_signer(&by_name(&outer_cert), outer.signer()).unwrap();
        let option_2 = builder.finish().unwrap();

        // The outer signature first, then what it covers, as the type it names.
        let info = ContentInfo::from_ber(&option_2, &mut []).unwrap();
        let layer = info.signed_data().unwrap();
        // It is not taken for the request itself.
        let provider = AnyKeyVerifierProvider::from_spki;
        let refused = CertificateSignedRequest::verify(&layer, &client_cert, provider).err();
        assert_eq!(refused, Some(CMCError::ContentType));
        let signer = layer.signers().next().unwrap().unwrap();
        let key = AnyKeyVerifierProvider::from_certificate(&outer_cert).unwrap();
        layer.verify_signer(&signer, &key).unwrap();
        let wrong = AnyKeyVerifierProvider::from_certificate(&client_cert[0]).unwrap();
        assert!(matches!(layer.verify_signer(&signer, &wrong), Err(CMSError::Signature(_))));
        let inside = ContentInfo {
            content_type: layer.encap_content_info.e_content_type.clone(),
            content: bouncycastle_pkix::asn1::Any::from_der(layer.content().unwrap()).unwrap(),
        };
        let inside = bouncycastle_pkix::asn1::encode_to_vec(&inside).unwrap();
        assert_eq!(read(&inside), Ok(content.clone()));
    }
}
