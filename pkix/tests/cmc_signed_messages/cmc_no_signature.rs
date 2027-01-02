//! `id-alg-noSignature`, RFC 10002 Appendix C.1, in a PKCS #10 request and in a Full PKI Request:
//! what is written, and that nothing which verifies takes it for a signature.
#![cfg(all(feature = "ecdsa", feature = "alloc"))]

use super::cmc_cms_common;

use bouncycastle_core::hex;
use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::cmc::{
    BodyPartID, CMCError, CertificateSignedRequest, NoSignatureRequest, SelfSignedRequest,
    TaggedRequest, oid, pki_data_without_signature, pki_data_without_signature_vec_backed,
    sign_with_requested_key_vec_backed,
};
use bouncycastle_pkix::cms::{
    CMSError, SignedData, SignedDataBuilder, SignerAttributes, SignerIdentifier,
};
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
use bouncycastle_pkix::x509::{AlgorithmParameters, Certificate, NameBuilder};

use cmc_cms_common::{Key, der, pki_data, signed_data};

/// The same as of a signed request, without a signature.
fn without_signature(key: &Key, signed: &[u8]) -> Vec<u8> {
    let request = CertificationRequest::from_der(signed).unwrap();
    let info = request.info();
    let mut builder = CertificationRequestBuilder::new(info.subject.clone(), key.spki());
    builder = builder.with_attributes(info.attributes.clone());
    builder.finish_without_signature().unwrap()
}

/// `id-alg-noSignature` with NULL parameters and a NoSignatureValue.
const ALGORITHM: [u8; 14] = [0x30, 12, 6, 8, 0x2B, 6, 1, 5, 5, 7, 6, 2, 5, 0];

fn value(over: &[u8]) -> Vec<u8> {
    [&[4, 20], SHA1::hash(over).as_slice()].concat()
}

fn message(content: &[u8]) -> Vec<u8> {
    let (attributes, mut scratch) = (SignerAttributes::new(), Vec::new());
    let builder =
        pki_data_without_signature_vec_backed(content, BodyPartID(1), &attributes, &mut scratch);
    builder.unwrap().finish().unwrap()
}

/// `message` with the one place of `from` in it changed to `to`, of the same length.
fn with(message: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let mut places = message.windows(from.len()).enumerate().filter(|(_, window)| *window == from);
    let (Some((at, _)), None) = (places.next(), places.next()) else { panic!("one place") };
    [&message[..at], to, &message[at + from.len()..]].concat()
}

#[test]
fn a_pkcs10_request() {
    let key = Key::new();
    let signed = key.pkcs10(Some(&key.identifier()));
    let request = without_signature(&key, &signed);
    let read = CertificationRequest::from_der(&request).unwrap();
    assert!(read.is_without_signature());
    assert!(!CertificationRequest::from_der(&signed).unwrap().is_without_signature());
    // The algorithm with its NULL, and the value in the BIT STRING, a hash of the
    // CertificationRequestInfo, whose octets are those of the signed request.
    let info = der(read.info());
    assert_eq!(info, der(CertificationRequest::from_der(&signed).unwrap().info()));
    let end = [&ALGORITHM[..], &[3, 23, 0], &value(&info)].concat();
    assert!(request.ends_with(&end));

    // No key verifies it, the request's own or one of another.
    let refused = read.verify_proof_of_possession(AnyKeyVerifierProvider::from_spki);
    assert_eq!(refused, Err(PKIXError::AlgorithmMismatch));
    let certificate = key.certificate("client", 1);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let provider = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    assert!(read.verify_signature(&provider).is_err());

    // The value is not looked at; the algorithm's parameters are.
    let other = with(&request, &value(&info), &[0x55; 22]);
    assert!(CertificationRequest::from_der(&other).unwrap().is_without_signature());
    let parameters = with(&request, &ALGORITHM, &[&ALGORITHM[..12], &[4, 0]].concat());
    assert!(!CertificationRequest::from_der(&parameters).unwrap().is_without_signature());

    let builder = CertificationRequestBuilder::new(read.info().subject.clone(), key.spki())
        .with_attributes(read.info().attributes.clone());
    let mut out = vec![0; request.len() + 22];
    let len = builder.clone().finish_without_signature_out(&mut out).unwrap();
    assert_eq!(out[..len], request);
    assert!(builder.finish_without_signature_out(&mut vec![0; request.len() - 1]).is_err());
}

/// No parameters is not NULL: "MUST be present and MUST be encoded as NULL".
#[test]
fn the_parameters_are_null() {
    // Of Python's making, as in `cmc_pop_challenge`.
    let request = hex::decode(concat!(
        "306d30440201003011310f300d06035504030c06636c69656e74302a300506032b656e032100010203040506",
        "0708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20a000300c06082b0601050507060205000317",
        "000414b7e239352710e19241442727921c3d3d856559bc",
    ))
    .unwrap();
    let read = CertificationRequest::from_der(&request).unwrap();
    assert!(read.is_without_signature());
    let parameters = &read.signature_algorithm.parameters;
    assert!(matches!(parameters, Some(AlgorithmParameters::Null(_))));
    let mut name = Vec::new();
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name("client").finish().unwrap();
    let key = read.info().subject_pk_info.clone();
    let made = CertificationRequestBuilder::new(name, key).finish_without_signature().unwrap();
    assert_eq!(made, request);

    let at = request.windows(14).position(|window| window == ALGORITHM).unwrap();
    let absent = [&ALGORITHM[..1], &[10], &ALGORITHM[2..12]].concat();
    let mut absent = [&request[..at], &absent, &request[at + 14..]].concat();
    absent[1] -= 2;
    assert!(!CertificationRequest::from_der(&absent).unwrap().is_without_signature());
}

#[test]
fn a_full_request() {
    let key = Key::new();
    let request = without_signature(&key, &key.pkcs10(Some(&key.identifier())));
    let content = pki_data(&[&request], &[]);
    let made = message(&content);
    let mut scratch = Vec::new();
    let data = signed_data(&made, &mut scratch);
    let read = NoSignatureRequest::from_signed_data(&data).unwrap();
    assert!(matches!(read.named_request(), TaggedRequest::tcr(_)));
    assert_eq!(read.named_request().body_part_id(), Ok(BodyPartID(1)));
    assert_eq!(read.content_of_unidentified_sender(), content);
    assert_eq!(read.pki_data_of_unidentified_sender().unwrap().encode().unwrap(), content);
    assert_eq!(format!("{read:?}"), format!("NoSignatureRequest(<{} octets>)", content.len()));

    // By key identifier, the algorithm with its NULL, and the value over the signed attributes as
    // a SET, which is what a signature would be over.
    let signer = data.signers().next().unwrap().unwrap();
    let SignerIdentifier::SubjectKeyIdentifier(named) = &signer.sid else { panic!("by key") };
    assert_eq!(named.as_bytes(), key.identifier());
    let mut attributes = der(signer.signed_attrs.as_ref().unwrap());
    assert!([0xA0, 0x31].contains(&attributes[0]));
    attributes[0] = 0x31;
    assert!(made.ends_with(&[&ALGORITHM[..], &[4, 22], &value(&attributes)].concat()));
    // The attributes are for the request all the same.
    let digest = SHA256::hash(&content);
    assert!(attributes.windows(32).any(|window| window == digest));

    // Nothing that verifies takes it.
    let provider = AnyKeyVerifierProvider::from_spki;
    let mismatch = || CMCError::CMS(CMSError::SignatureAlgorithmMismatch);
    assert_eq!(SelfSignedRequest::verify(&data, provider).err(), Some(mismatch()));
    let certificate = key.certificate("client", 1);
    let certificate = [Certificate::from_der(&certificate).unwrap()];
    let verified = CertificateSignedRequest::verify(&data, &certificate, provider);
    assert!(verified.is_err(), "{verified:?}");
    let verifier = AnyKeyVerifierProvider::from_certificate(&certificate[0]).unwrap();
    assert!(data.verify_signer(&signer, &verifier).is_err());

    // Neither the value nor the content is looked at.
    let other = with(&made, &value(&attributes), &[0x55; 22]);
    let mut scratch = Vec::new();
    NoSignatureRequest::from_signed_data(&signed_data(&other, &mut scratch)).unwrap();
    let other = with(&made, &digest, &[0x55; 32]);
    let mut scratch = Vec::new();
    NoSignatureRequest::from_signed_data(&signed_data(&other, &mut scratch)).unwrap();

    let (attributes, mut fixed) = (SignerAttributes::new(), vec![0; 1024]);
    let fixed = pki_data_without_signature(&content, BodyPartID(1), &attributes, &mut fixed);
    assert_eq!(fixed.unwrap().finish().unwrap(), made);
    let (attributes, mut scratch) = (SignerAttributes::new(), Vec::new());
    let another =
        pki_data_without_signature_vec_backed(&content, BodyPartID(2), &attributes, &mut scratch);
    assert!(another.is_err());
}

/// What is signed is not without a signature, and what names its signer otherwise is not for a
/// request.
#[test]
fn what_is_no_such_request() {
    let key = Key::new();
    let content = pki_data(&[&key.pkcs10(Some(&key.identifier()))], &[]);
    let read = |message: &[u8]| {
        let mut scratch = Vec::new();
        let data: SignedData<'_> = signed_data(message, &mut scratch);
        NoSignatureRequest::from_signed_data(&data).map(|_| ())
    };
    let (attributes, mut scratch) = (SignerAttributes::new(), Vec::new());
    let signed = sign_with_requested_key_vec_backed(
        &content,
        BodyPartID(1),
        key.signer(),
        &attributes,
        &mut scratch,
    );
    let signed = signed.unwrap().finish().unwrap();
    let mismatch = CMCError::CMS(CMSError::SignatureAlgorithmMismatch);
    assert_eq!(read(&signed), Err(mismatch));

    let made = message(&content);
    assert_eq!(read(&made), Ok(()));
    let parameters = with(&made, &ALGORITHM, &[&ALGORITHM[..12], &[4, 0]].concat());
    assert!(matches!(read(&parameters), Err(CMCError::CMS(_))));

    // A key that no request names, and none of any.
    let mut swapped = made.clone();
    let identifier = key.identifier();
    let at = made.windows(20).rposition(|window| window == identifier).unwrap();
    swapped[at] ^= 1;
    assert_eq!(read(&swapped).err(), Some(CMCError::NoRequestForSigner));
    let (attributes, mut scratch) = (SignerAttributes::new(), Vec::new());
    let none = pki_data(&[&key.pkcs10(None)], &[]);
    let refused =
        pki_data_without_signature_vec_backed(&none, BodyPartID(1), &attributes, &mut scratch);
    assert_eq!(refused.err(), Some(CMCError::NoSubjectKeyIdentifier));

    // No signer at all, as a revocation request has it.
    let mut scratch = Vec::new();
    let unsigned = SignedDataBuilder::new_vec_backed(&content, &mut scratch)
        .with_content_type(oid::ID_CCT_PKI_DATA);
    let unsigned = unsigned.finish().unwrap();
    assert_eq!(read(&unsigned).err(), Some(CMCError::SignerCount));
}
