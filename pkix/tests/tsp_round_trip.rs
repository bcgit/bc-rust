//! A requester and a TSA made here, end to end: the request, the token under each form of
//! the signing-certificate attribute, the response, its validation and the token's
//! verification.

#[path = "tsp_common/mod.rs"]
mod common;

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::traits::{
    AlgorithmOID, HashAlgParams, HashOneShot, KeyPairGenerator, PublicKey,
};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_pkix::asn1::{ErrorKind, Int, OID, UTF8String};
use bouncycastle_pkix::cms::{SignerIdentifier, oid as cms_oid};
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA384, ID_SHA512};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, KeySigner, KeyVerifierProvider, PKIXSignatureAlgorithm,
};
use bouncycastle_pkix::tsp::{
    Accuracy, MessageImprint, TSPError, TSTInfo, TimeStampReq, TimeStampResp, TimeStampToken,
    TimeStampTokenBuilder, oid,
};
use bouncycastle_pkix::x509::algorithms::ml_dsa_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AttributeTypeAndValue, AttributeValue, Certificate, CertificateBuilder,
    ExtendedKeyUsage, Extension, Extensions, GeneralName, Name, Time, Validity, oid as x509_oid,
};
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey};
use bouncycastle_rng::DefaultRNG;
use common::{Tsa, gen_time, granted, token, tsa, tst_info};

const DATA: &[u8] = b"a document to be time-stamped";

/// The request, sent and read back as the TSA reads it.
fn request_der(digest: &[u8], nonce: &[u8], cert_req: bool) -> Vec<u8> {
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, digest))
        .with_nonce(Int::new(nonce).unwrap())
        .with_cert_req(cert_req);
    let mut out = vec![0u8; 128];
    let len = request.encode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

/// A request's `encode` is its `encode_out`, and a random nonce is eight octets that are a
/// positive INTEGER, another each time; an RNG's failure is reported as its own.
#[test]
fn a_request_encodes_and_draws_its_nonce() {
    struct Failing;
    impl bouncycastle_core::traits::RNG for Failing {
        fn add_seed_keymaterial(
            &mut self,
            _: &dyn bouncycastle_core::key_material::KeyMaterialTrait,
        ) -> Result<(), RNGError> {
            Err(RNGError::Uninitialized)
        }
        fn next_int(&mut self) -> Result<u32, RNGError> {
            Err(RNGError::Uninitialized)
        }
        fn next_bytes_out(&mut self, _: &mut [u8]) -> Result<usize, RNGError> {
            Err(RNGError::Uninitialized)
        }
        fn fill_keymaterial_out(
            &mut self,
            _: &mut dyn bouncycastle_core::key_material::KeyMaterialTrait,
        ) -> Result<usize, RNGError> {
            Err(RNGError::Uninitialized)
        }
        fn security_strength(&self) -> bouncycastle_core::security_strength::SecurityStrength {
            bouncycastle_core::security_strength::SecurityStrength::None
        }
    }

    let digest = SHA256::hash(DATA);
    let imprint = || MessageImprint::new(ID_SHA256, &digest);
    let mut rng = DefaultRNG::default();
    let (mut first, mut second) = ([0u8; 8], [0u8; 8]);
    let request = TimeStampReq::new(imprint()).with_random_nonce(&mut rng, &mut first).unwrap();
    let other = TimeStampReq::new(imprint()).with_random_nonce(&mut rng, &mut second).unwrap();
    let nonce = request.nonce.as_ref().unwrap().as_bytes();
    assert_eq!(nonce.len(), 8);
    assert!((0x40..=0x7F).contains(&nonce[0]));
    assert_ne!(request.nonce, other.nonce);

    let mut out = [0u8; 128];
    let len = request.encode_out(&mut out).unwrap();
    assert_eq!(request.encode().unwrap(), out[..len]);
    assert_eq!(TimeStampReq::from_der(&out[..len]).unwrap(), request);

    let mut scratch = [0u8; 8];
    let refused = TimeStampReq::new(imprint()).with_random_nonce(&mut Failing, &mut scratch);
    assert_eq!(refused.unwrap_err(), TSPError::RNG(RNGError::Uninitialized));
    assert_eq!(TSPError::RNG(RNGError::Uninitialized).to_string(), "RNG: Uninitialized");
}

/// One exchange with the certificate identified under `H`; returns the token's DER.
fn exchange<H>(tsa: &Tsa, cert_req: bool) -> Vec<u8>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
{
    let digest = SHA256::hash(DATA);
    let sent = request_der(&digest, &[0x40, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07], cert_req);

    // The TSA.
    let received = TimeStampReq::from_der(&sent).unwrap();
    let info = tst_info(&received);
    let answer = granted(&token::<H>(tsa, &info, received.cert_req));

    // The requester.
    let request = TimeStampReq::from_der(&sent).unwrap();
    let response = TimeStampResp::from_ber(&answer, &mut []).unwrap();
    let validated = response.validate(&request).unwrap();
    assert_eq!(*validated.tst_info(), info);
    validated.tst_info().check_imprint(&ID_SHA256, &digest).unwrap();
    assert_eq!(validated.tst_info().gen_time, gen_time());
    assert_eq!(validated.tst_info().serial_number, Int::new(&[0x2A]).unwrap());
    let provider = KeyVerifierProvider::new(&tsa.pk);
    validated.verify(&tsa.certificate, &provider).unwrap();
    validated.verify_as::<H, _>(&tsa.certificate, &provider).unwrap();
    validated.verify_by_certificate(&tsa.certificate).unwrap();

    // The token, kept, reads the same without the response around it.
    let raw = response.time_stamp_token.as_ref().unwrap().raw.to_vec();
    assert!(answer.ends_with(&raw));
    let kept = TimeStampToken::from_ber(&raw, &mut []).unwrap();
    assert_eq!(kept.tst_info(), validated.tst_info());
    kept.verify(&tsa.certificate, &provider).unwrap();
    raw
}

/// The attribute types of the token's signer, in their encoded order.
fn attribute_types(token: &TimeStampToken<'_>) -> Vec<OID<'static>> {
    let attributes = token.signer_info().signed_attrs.as_ref().unwrap();
    let known = [
        cms_oid::ID_CONTENT_TYPE,
        cms_oid::ID_MESSAGE_DIGEST,
        oid::ID_AA_SIGNING_CERTIFICATE,
        oid::ID_AA_SIGNING_CERTIFICATE_V2,
    ];
    attributes
        .iter()
        .map(|a| a.unwrap().attr_type)
        .map(|t| known.iter().find(|k| **k == t).unwrap().clone())
        .collect()
}

#[test]
fn a_sha256_identifier_is_signing_certificate_v2_with_the_default_algorithm() {
    let tsa = tsa();
    let raw = exchange::<SHA256>(&tsa, true);
    let token = TimeStampToken::from_ber(&raw, &mut []).unwrap();

    // RFC 5652 Section 5.1: version 3 for content other than id-data; one signer, named by
    // issuer and serial number; the certificate carried, as certReq asked.
    let signed = token.signed_data();
    assert_eq!(signed.version, 3);
    assert_eq!(signed.encap_content_info.e_content_type, oid::ID_CT_TST_INFO);
    assert_eq!(signed.signers().count(), 1);
    let certificate = Certificate::from_der(&tsa.certificate).unwrap();
    assert_eq!(token.signer_info().sid, SignerIdentifier::from_certificate(&certificate));
    assert_eq!(token.signer_info().version, 1);
    let carried: Vec<_> = signed.certificates().map(|c| c.unwrap()).collect();
    assert_eq!(carried, [certificate]);
    let attributes = token.signer_info().signed_attrs.as_ref().unwrap();
    assert_eq!(attributes.content_type().unwrap(), oid::ID_CT_TST_INFO);

    // The attributes in DER order: content-type, message-digest, signing-certificate-v2.
    assert_eq!(
        attribute_types(&token),
        [cms_oid::ID_CONTENT_TYPE, cms_oid::ID_MESSAGE_DIGEST, oid::ID_AA_SIGNING_CERTIFICATE_V2]
    );
    assert!(token.signing_certificate().unwrap().is_none());
    let signing = token.signing_certificate_v2().unwrap().unwrap();
    assert!(signing.policies.is_none());
    let ids: Vec<_> = signing.certs.iter().map(|id| id.unwrap()).collect();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].hash_algorithm, AlgorithmIdentifier::new(ID_SHA256));
    assert_eq!(ids[0].cert_hash.as_bytes(), SHA256::hash(&tsa.certificate));
    assert!(ids[0].issuer_serial.is_none());
    // The DEFAULT is not encoded: SEQUENCE { SEQUENCE { SEQUENCE { OCTET STRING (32) } } }.
    let value = attributes
        .get(&oid::ID_AA_SIGNING_CERTIFICATE_V2)
        .unwrap()
        .unwrap()
        .single_value()
        .unwrap();
    assert_eq!(value.raw().len(), 40);
    assert_eq!(&value.raw()[..8], [0x30, 0x26, 0x30, 0x24, 0x30, 0x22, 0x04, 0x20]);

    // Another hash is not this token's.
    let provider = KeyVerifierProvider::new(&tsa.pk);
    assert_eq!(
        token.verify_as::<SHA384, _>(&tsa.certificate, &provider),
        Err(TSPError::CertificateHashAlgorithm)
    );
    assert_eq!(
        token.verify_as::<SHA1, _>(&tsa.certificate, &provider),
        Err(TSPError::CertificateHashAlgorithm)
    );
}

#[test]
fn sha384_and_sha512_identifiers_name_their_algorithm() {
    let tsa = tsa();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    let raw = exchange::<SHA384>(&tsa, false);
    let token = TimeStampToken::from_ber(&raw, &mut []).unwrap();
    // certReq was not set: "the certificates field .. MUST not be present".
    assert!(token.signed_data().certificates.is_none());
    let signing = token.signing_certificate_v2().unwrap().unwrap();
    let id = signing.certs.iter().next().unwrap().unwrap();
    assert_eq!(id.hash_algorithm, AlgorithmIdentifier::new(ID_SHA384));
    assert_eq!(id.cert_hash.as_bytes(), SHA384::hash(&tsa.certificate));
    assert_eq!(
        token.verify_as::<SHA256, _>(&tsa.certificate, &provider),
        Err(TSPError::CertificateHashAlgorithm)
    );

    let raw = exchange::<SHA512>(&tsa, true);
    let token = TimeStampToken::from_ber(&raw, &mut []).unwrap();
    let signing = token.signing_certificate_v2().unwrap().unwrap();
    let id = signing.certs.iter().next().unwrap().unwrap();
    assert_eq!(id.hash_algorithm, AlgorithmIdentifier::new(ID_SHA512));
    assert_eq!(id.cert_hash.as_bytes(), SHA512::hash(&tsa.certificate));
    assert_eq!(
        attribute_types(&token),
        [cms_oid::ID_CONTENT_TYPE, cms_oid::ID_MESSAGE_DIGEST, oid::ID_AA_SIGNING_CERTIFICATE_V2]
    );
}

#[test]
fn a_sha1_identifier_is_the_signing_certificate_attribute() {
    let tsa = tsa();
    let raw = exchange::<SHA1>(&tsa, false);
    let token = TimeStampToken::from_ber(&raw, &mut []).unwrap();
    assert!(token.signing_certificate_v2().unwrap().is_none());
    let signing = token.signing_certificate().unwrap().unwrap();
    let ids: Vec<_> = signing.certs.iter().map(|id| id.unwrap()).collect();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].cert_hash.as_bytes(), SHA1::hash(&tsa.certificate));
    assert!(ids[0].issuer_serial.is_none());
    // The shorter attribute sorts between the other two.
    assert_eq!(
        attribute_types(&token),
        [cms_oid::ID_CONTENT_TYPE, oid::ID_AA_SIGNING_CERTIFICATE, cms_oid::ID_MESSAGE_DIGEST]
    );
    let provider = KeyVerifierProvider::new(&tsa.pk);
    assert_eq!(
        token.verify_as::<SHA256, _>(&tsa.certificate, &provider),
        Err(TSPError::CertificateHashAlgorithm)
    );
}

#[test]
fn an_ml_dsa_65_tsa_round_trips() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = MLDSA65PrivateKey::generate(&mut rng).unwrap();
    let pk_bytes = pk.encode();
    let cn = [AttributeTypeAndValue {
        r#type: x509_oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("ML-DSA TSA")),
    }];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let mut eku_scratch = [0u8; 32];
    let extensions = [ExtendedKeyUsage::from_slice(&[x509_oid::ID_KP_TIME_STAMPING])
        .to_extension(true, &mut eku_scratch)
        .unwrap()];
    let mut ext_scratch = [0u8; 64];
    let mut certificate = vec![0u8; 16384];
    let len = CertificateBuilder::new(
        Int::new(&[0x09]).unwrap(),
        name.clone(),
        Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        },
        name,
        ml_dsa_subject_public_key_info::<MLDSA65, MLDSA65_SIG_LEN>(&pk_bytes).unwrap(),
    )
    .with_extensions(Extensions::from_slice(&extensions, &mut ext_scratch).unwrap())
    .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut certificate)
    .unwrap();
    certificate.truncate(len);

    let digest = SHA512::hash(DATA);
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA512, &digest)).with_cert_req(true);
    let info = tst_info(&request);
    let mut out = vec![0u8; 32768];
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    // No hash is named: the certificate's identifier is under the signer's digest.
    let len = TimeStampTokenBuilder::new(&certificate, info)
        .with_certificate(true)
        .sign_out(signer, &mut out)
        .unwrap();
    assert!(out[len..].iter().all(|&b| b == 0));
    let answer = granted(&out[..len]);

    let response = TimeStampResp::from_ber(&answer, &mut []).unwrap();
    let token = response.validate(&request).unwrap();
    assert_eq!(token.signer_info().signature_algorithm, MLDSA65::algorithm_identifier());
    let signing = token.signing_certificate_v2().unwrap().unwrap();
    let id = signing.certs.iter().next().unwrap().unwrap();
    assert_eq!(id.hash_algorithm, AlgorithmIdentifier::new(ID_SHA512));
    assert_eq!(id.cert_hash.as_bytes(), SHA512::hash(&certificate));
    // The key from the certificate the token carries, whatever its algorithm.
    let carried = token.signed_data().find_certificate(&token.signer_info().sid).unwrap().unwrap();
    let mut carried_der = vec![0u8; 16384];
    let carried_len = carried.encode_out(&mut carried_der).unwrap();
    assert_eq!(&carried_der[..carried_len], certificate);
    let provider = AnyKeyVerifierProvider::from_certificate(&carried).unwrap();
    token.verify(&carried_der[..carried_len], &provider).unwrap();
}

/// The builder answers a request in one step: the response is the `granted` status around
/// the token `sign_out` would have written, and every optional field it sets is in it.
#[test]
fn the_builder_answers_a_request() {
    let tsa = tsa();
    let digest = SHA256::hash(DATA);
    let nonce = [0x40, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let certificate = Certificate::from_der(&tsa.certificate).unwrap();
    let name = GeneralName::DirectoryName(certificate.tbs().subject.clone());
    let accuracy = Accuracy { seconds: Some(1), millis: Some(500), micros: None };

    for cert_req in [false, true] {
        let sent = request_der(&digest, &nonce, cert_req);
        let received = TimeStampReq::from_der(&sent).unwrap();
        let serial = Int::new(&[0x2A]).unwrap();
        let builder = TimeStampTokenBuilder::for_request(
            &tsa.certificate,
            &received,
            common::POLICY,
            serial,
            gen_time(),
        )
        .unwrap()
        .with_accuracy(accuracy)
        .with_ordering(true)
        .with_tsa(name.clone());
        let mut expected = tst_info(&received).with_accuracy(accuracy);
        expected.ordering = true;
        expected.tsa = Some(name.clone());
        assert_eq!(*builder.tst_info(), expected);

        let mut out = vec![0xFFu8; 4096];
        let signer = KeySigner::new(&tsa.sk, &mut DefaultRNG::default()).unwrap();
        let len = builder.sign_response_out(signer, &mut out).unwrap();
        assert!(out[len..].iter().all(|&b| b == 0));

        let response = TimeStampResp::from_ber(&out[..len], &mut []).unwrap();
        let token = response.validate(&received).unwrap();
        assert_eq!(*token.tst_info(), expected);
        token.verify(&tsa.certificate, &KeyVerifierProvider::new(&tsa.pk)).unwrap();
        let carried = token.signed_data().find_certificate(&token.signer_info().sid).unwrap();
        assert_eq!(carried.is_some(), cert_req);
        // The response is the granted status around the token.
        let raw = response.time_stamp_token.as_ref().unwrap().raw;
        assert_eq!(out[..len], granted(raw));
    }

    // Another policy than the one asked for is not answered.
    let request =
        TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest)).with_policy(common::POLICY);
    let other = TimeStampTokenBuilder::for_request(
        &tsa.certificate,
        &request,
        bouncycastle_pkix::asn1::oid!("1.2.3.4"),
        Int::new(&[1]).unwrap(),
        gen_time(),
    );
    assert_eq!(other.err(), Some(TSPError::PolicyMismatch));

    // A failure leaves the response's buffer zeroed as well.
    let builder = TimeStampTokenBuilder::new(&tsa.certificate, tst_info(&request))
        .with_certificate_hash::<SHA256>();
    let signer = KeySigner::new(&tsa.sk, &mut DefaultRNG::default()).unwrap();
    let mut small = vec![0xFFu8; 300];
    assert!(matches!(builder.sign_response_out(signer, &mut small), Err(TSPError::ASN1(_))));
    assert!(small.iter().all(|&b| b == 0));
}

/// The `TSTInfo`'s extensions are the builder's.
#[test]
fn the_builder_sets_extensions() {
    let tsa = tsa();
    let digest = SHA256::hash(DATA);
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest));
    let extension =
        [Extension::new(bouncycastle_pkix::asn1::oid!("1.2.3.4"), false, &[0x05, 0x00])];
    let mut scratch = [0u8; 32];
    let extensions = Extensions::from_slice(&extension, &mut scratch).unwrap();
    let signer = KeySigner::new(&tsa.sk, &mut DefaultRNG::default()).unwrap();
    let mut out = vec![0u8; 4096];
    let len = TimeStampTokenBuilder::new(&tsa.certificate, tst_info(&request))
        .with_certificate_hash::<SHA256>()
        .with_extensions(extensions.clone())
        .sign_out(signer, &mut out)
        .unwrap();
    let token = TimeStampToken::from_ber(&out[..len], &mut []).unwrap();
    assert_eq!(token.tst_info().extensions, Some(extensions));
}

#[test]
fn signing_refuses_what_is_not_a_token_and_leaves_the_buffer_zeroed() {
    let tsa = tsa();
    let digest = SHA256::hash(DATA);
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest));
    let info = tst_info(&request);
    let mut out = vec![0xFFu8; 4096];
    let sign = |info: &TSTInfo<'_>, certificate: &[u8], out: &mut [u8]| {
        let signer = KeySigner::new(&tsa.sk, &mut DefaultRNG::default()).unwrap();
        TimeStampTokenBuilder::new(certificate, info.clone())
            .with_certificate_hash::<SHA256>()
            .sign_out(signer, out)
    };

    let mut version_2 = info.clone();
    version_2.version = 2;
    assert_eq!(
        sign(&version_2, &tsa.certificate, &mut out),
        Err(TSPError::InvalidForCreation("TSTInfo version must be 1"))
    );
    assert!(out.iter().all(|&b| b == 0));

    // A certificate that is not a TSA's, and one that is not a certificate.
    let not_critical = common::tsa_with_usage(Some((false, &[x509_oid::ID_KP_TIME_STAMPING])));
    out.fill(0xFF);
    assert_eq!(sign(&info, &not_critical.certificate, &mut out), Err(TSPError::ExtendedKeyUsage));
    assert!(out.iter().all(|&b| b == 0));
    assert!(matches!(sign(&info, &tsa.certificate[1..], &mut out), Err(TSPError::ASN1(_))));

    // Too small for the TSTInfo, and too small for the rest.
    let info_len = {
        let mut encoded = [0u8; 256];
        info.encode_out(&mut encoded).unwrap()
    };
    let mut small = vec![0xFFu8; info_len - 1];
    let Err(TSPError::ASN1(e)) = sign(&info, &tsa.certificate, &mut small) else { panic!() };
    assert_eq!(*e.kind(), ErrorKind::InsufficientSize { required: info_len });
    assert!(small.iter().all(|&b| b == 0));
    let mut small = vec![0xFFu8; 300];
    assert!(matches!(sign(&info, &tsa.certificate, &mut small), Err(TSPError::ASN1(_))));
    assert!(small.iter().all(|&b| b == 0));

    // And enough: the token, with nothing after it.
    out.fill(0xFF);
    let len = sign(&info, &tsa.certificate, &mut out).unwrap();
    assert!(out[len..].iter().all(|&b| b == 0));
    let token = TimeStampToken::from_ber(&out[..len], &mut []).unwrap();
    assert_eq!(*token.tst_info(), info);
}
