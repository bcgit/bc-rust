//! The CMS algorithm protection attribute (RFC 6211): written for every signer unless
//! the caller leaves it out, on every way of making a signed-data, with the signer's two
//! identifiers in it, and never taken from the caller;
//! and held to the signer's identifiers when a message is verified (Section 3.1).
#![cfg(all(
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "rsa",
    feature = "std"
))]

#[path = "cms_signer_common/mod.rs"]
mod common;
#[path = "tsp_common/mod.rs"]
mod tsp_common;

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_ec::ed25519::{Ed25519, Ed25519PrivateKey};
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256};
use bouncycastle_modexp::rsa::{RSAPrivateKey, RSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, OctetString, encode_to_slice};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, EncodedAttribute, SignedDataStreamReader, SignerAttributes,
    SignerIdentifier, SignerInfo, StreamEvent, oid as cms_oid, sign_data, sign_data_out,
};
use bouncycastle_pkix::operator::eddsa::OneShotKeyVerifierProvider;
use bouncycastle_pkix::operator::{
    ContentSigner, ContentVerifierProvider, DeterministicKeySigner, KeySigner, KeyVerifierProvider,
    OneShotKeySigner, WithDigest,
};
use bouncycastle_pkix::tsp::{MessageImprint, TimeStampReq, TimeStampTokenBuilder};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, Time, oid as x509_oid};
use bouncycastle_pqc::mldsa::MLDSA65PrivateKey;
use bouncycastle_rng::DefaultRNG;
use common::{CONTENT, built, ec_key, streamed};

type PssKey = RSAPrivateKey<RSA2048_PSS_SHA256>;

fn pss_key() -> (RSAPublicKey<RSA2048_PSS_SHA256>, PssKey) {
    PssKey::generate(&mut DefaultRNG::default()).unwrap()
}

fn pss_signer(sk: &PssKey) -> impl ContentSigner + '_ {
    KeySigner::new(sk, &mut DefaultRNG::default()).unwrap()
}

fn sid() -> SignerIdentifier<'static> {
    SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"protected-key"))
}

fn der(identifier: &AlgorithmIdentifier<'_>) -> Vec<u8> {
    let mut out = [0u8; 128];
    encode_to_slice(identifier, &mut out).unwrap().to_vec()
}

/// The one signer of `message`, verified with `provider` and handed to `check`.
fn signer_of<P: ContentVerifierProvider>(
    message: &[u8],
    provider: &P,
    check: impl FnOnce(&SignerInfo<'_>),
) {
    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(message, &mut scratch).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer, provider).unwrap();
    check(&signer);
}

/// `CMSAlgorithmProtection ::= SEQUENCE { digestAlgorithm, signatureAlgorithm [1] }`
/// with the signer's two identifiers, the second under its IMPLICIT tag: the value of
/// the one such attribute `signer` has.
fn assert_protected(signer: &SignerInfo<'_>) {
    let digest = der(&signer.digest_algorithm);
    let mut signature = der(&signer.signature_algorithm);
    assert_eq!(signature[0], 0x30);
    signature[0] = 0xA1;
    let expected = tsp_common::seq(&[&digest, &signature]);
    let attributes = signer.signed_attrs.as_ref().unwrap();
    let found: Vec<_> = attributes
        .iter()
        .map(|a| a.unwrap())
        .filter(|a| a.attr_type == cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION)
        .collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].single_value().unwrap().raw(), &expected[..]);
    assert!(attributes.is_der_form());
}

fn assert_unprotected(signer: &SignerInfo<'_>) {
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert!(attributes.get(&cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION).unwrap().is_none());
}

#[test]
fn an_rsa_pss_signer_is_protected_on_every_path() {
    let (pk, sk) = pss_key();
    let provider = KeyVerifierProvider::new(&pk);
    let sid = sid();
    let none = SignerAttributes::new();

    let message = built(&sid, pss_signer(&sk), &none).unwrap();
    signer_of(&message, &provider, |signer| {
        assert_protected(signer);
        assert_eq!(signer.signed_attrs.as_ref().unwrap().len(), 3);
    });
    let mut scratch = Vec::new();
    let mut builder =
        bouncycastle_pkix::cms::SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
    builder.add_signer(&sid, pss_signer(&sk)).unwrap();
    signer_of(&builder.finish().unwrap(), &provider, assert_protected);

    signer_of(&streamed(&sid, pss_signer(&sk), &none).unwrap(), &provider, assert_protected);
    signer_of(
        &sign_data(CONTENT, &sid, None, pss_signer(&sk)).unwrap(),
        &provider,
        assert_protected,
    );
    let mut out = vec![0u8; 4096];
    let len = sign_data_out(CONTENT, &sid, None, pss_signer(&sk), &mut out).unwrap();
    signer_of(&out[..len], &provider, assert_protected);

    // Another content digest is the one copied.
    let signer = WithDigest::<SHA512, _>::new(pss_signer(&sk));
    let message = built(&sid, signer, &none).unwrap();
    signer_of(&message, &WithDigest::<SHA512, _>::new(KeyVerifierProvider::new(&pk)), |signer| {
        assert_eq!(signer.digest_algorithm.algorithm.to_string(), "2.16.840.1.101.3.4.2.3");
        assert_protected(signer);
    });
}

/// A time-stamp token is a signed-data made through the same signer encoder.
#[test]
fn an_rsa_pss_time_stamp_token_is_protected() {
    let (pk, sk) = pss_key();
    let tsa = tsp_common::tsa();
    let digest = [0x11u8; 32];
    let request = TimeStampReq::new(MessageImprint::new(
        bouncycastle_pkix::operator::oid::ID_SHA256,
        &digest,
    ));
    let info = tsp_common::tst_info(&request);
    let builder = TimeStampTokenBuilder::new(&tsa.certificate, info);
    let token = builder.sign(pss_signer(&sk)).unwrap();
    let content = ContentInfo::from_ber(&token, &mut []).unwrap();
    let signed = content.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer, &KeyVerifierProvider::new(&pk)).unwrap();
    assert_protected(&signer);
    assert_eq!(signer.signed_attrs.as_ref().unwrap().len(), 4);

    // As the fixtures' own key, ECDSA, is.
    let token = tsp_common::token::<SHA256>(&tsa, &tsp_common::tst_info(&request), false);
    let content = ContentInfo::from_ber(&token, &mut []).unwrap();
    let signed = content.signed_data().unwrap();
    assert_protected(&signed.signers().next().unwrap().unwrap());
}

/// Absent parameters (ECDSA, Ed25519, ML-DSA) and NULL parameters (RSASSA-PKCS1-v1_5)
/// are protected as well.
#[test]
fn signers_without_parameters_are_protected() {
    let mut rng = DefaultRNG::default();
    let sid = sid();
    let none = SignerAttributes::new();

    let (pk, sk) = ec_key();
    let provider = KeyVerifierProvider::new(&pk);
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    assert_eq!(signer().algorithm_identifier().parameters, None);
    signer_of(&built(&sid, signer(), &none).unwrap(), &provider, assert_protected);
    signer_of(&streamed(&sid, signer(), &none).unwrap(), &provider, assert_protected);
    signer_of(&sign_data(CONTENT, &sid, None, signer()).unwrap(), &provider, assert_protected);

    let (pk, sk) = Ed25519PrivateKey::generate(&mut rng).unwrap();
    let provider = OneShotKeyVerifierProvider::new(&pk);
    let (mut gathered, mut again) = ([0u8; 512], [0u8; 512]);
    let signer = OneShotKeySigner::<Ed25519, _, 64>::new(&sk, &mut gathered);
    assert_eq!(signer.algorithm_identifier().parameters, None);
    signer_of(&built(&sid, signer, &none).unwrap(), &provider, assert_protected);
    let signer = OneShotKeySigner::<Ed25519, _, 64>::new(&sk, &mut again);
    signer_of(&streamed(&sid, signer, &none).unwrap(), &provider, assert_protected);

    let (pk, sk) = MLDSA65PrivateKey::generate(&mut rng).unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    assert_eq!(signer().algorithm_identifier().parameters, None);
    signer_of(&built(&sid, signer(), &none).unwrap(), &provider, assert_protected);
    signer_of(&streamed(&sid, signer(), &none).unwrap(), &provider, assert_protected);

    let (pk, sk) = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::generate(&mut rng).unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    let signer = || DeterministicKeySigner::new(&sk).unwrap();
    assert!(signer().algorithm_identifier().parameters.is_some());
    signer_of(&built(&sid, signer(), &none).unwrap(), &provider, assert_protected);
    signer_of(&streamed(&sid, signer(), &none).unwrap(), &provider, assert_protected);
}

/// `SignerAttributes::without_algorithm_protection` leaves the attribute out, whatever
/// the signature algorithm's parameters, and the message verifies.
#[test]
fn a_signer_asked_to_is_not_protected() {
    let sid = sid();
    let without = SignerAttributes::new().without_algorithm_protection();

    let (pk, sk) = pss_key();
    let provider = KeyVerifierProvider::new(&pk);
    signer_of(&built(&sid, pss_signer(&sk), &without).unwrap(), &provider, |signer| {
        assert_unprotected(signer);
        assert_eq!(signer.signed_attrs.as_ref().unwrap().len(), 2);
    });
    signer_of(&streamed(&sid, pss_signer(&sk), &without).unwrap(), &provider, assert_unprotected);

    let (pk, sk) = ec_key();
    let provider = KeyVerifierProvider::new(&pk);
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    signer_of(&built(&sid, signer(), &without).unwrap(), &provider, assert_unprotected);
    signer_of(&streamed(&sid, signer(), &without).unwrap(), &provider, assert_unprotected);
    // The other attributes are as asked for.
    let timed = without.clone().with_signing_time(Time::new(2026, 12, 19, 9, 0, 0).unwrap());
    signer_of(&built(&sid, signer(), &timed).unwrap(), &provider, |signer| {
        assert_unprotected(signer);
        assert_eq!(signer.signed_attrs.as_ref().unwrap().len(), 3);
    });
}

/// The attribute is the builder's: RFC 6211 Section 2 allows one instance, signed.
#[test]
fn the_attribute_is_not_taken_from_the_caller() {
    let (_, sk) = ec_key();
    let signer = || KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap();
    let list = [EncodedAttribute::new(cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION, &[0x30, 0x00])];
    for attributes in
        [SignerAttributes::new().with_signed(&list), SignerAttributes::new().with_unsigned(&list)]
    {
        assert_eq!(built(&sid(), signer(), &attributes), Err(CMSError::RefusedAttribute));
        assert_eq!(streamed(&sid(), signer(), &attributes), Err(CMSError::RefusedAttribute));
    }
}

/// What the whole-message verifier and the stream reader's each say of the one signer
/// of `message`.
fn verified<P: ContentVerifierProvider>(message: &[u8], provider: &P) -> [Result<(), CMSError>; 2] {
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let whole = signed.verify_signer(&signer, provider);

    let mut scratch = vec![0u8; 4096];
    let mut reader = SignedDataStreamReader::new(&mut scratch);
    let mut at = 0;
    loop {
        let step = reader.step(&message[at..], true).unwrap();
        at += step.consumed;
        if matches!(step.event, StreamEvent::End) {
            break;
        }
    }
    let trailer = reader.trailer().unwrap();
    let signer = trailer.signers().next().unwrap().unwrap();
    [whole, reader.verify_signer(&signer, provider)]
}

fn assert_verifies<P: ContentVerifierProvider>(message: &[u8], provider: &P) {
    assert_eq!(verified(message, provider), [Ok(()), Ok(())]);
}

fn assert_mismatch<P: ContentVerifierProvider>(message: &[u8], provider: &P) {
    let mismatch = || Err(CMSError::AlgorithmProtectionMismatch);
    assert_eq!(verified(message, provider), [mismatch(), mismatch()]);
}

const SHA256_ID: &[u8] =
    &[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA512_ID: &[u8] =
    &[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
/// ecdsa-with-SHA256 and ecdsa-with-SHA384, under `[1]`.
const ECDSA_SHA256_1: &[u8] =
    &[0xA1, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const ECDSA_SHA384_1: &[u8] =
    &[0xA1, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// A signed-data over `CONTENT` signed with the TSP fixtures' P-256 key, SHA-256 and
/// ecdsa-with-SHA256 in its `SignerInfo`, whose signed attributes include `attributes`.
fn handmade(tsa: &tsp_common::Tsa, attributes: Vec<Vec<u8>>) -> Vec<u8> {
    tsp_common::handmade_token(
        tsa,
        &tsp_common::Handmade {
            e_content_type: cms_oid::ID_DATA,
            content: Some(CONTENT),
            attributes: Some(attributes),
            signers: 1,
        },
    )
}

fn protection(value: &[u8]) -> Vec<u8> {
    tsp_common::attribute(&cms_oid::ID_AA_CMS_ALGORITHM_PROTECTION, value)
}

/// RFC 6211 Section 3.1, on a message whose signature is good: the attribute that names
/// the signer's algorithms verifies, by both verifiers, and one that names another digest
/// or another signature algorithm does not.
#[test]
fn an_attribute_that_disagrees_with_the_signer_is_refused() {
    let tsa = tsp_common::tsa();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    let seq = |parts: &[&[u8]]| tsp_common::seq(parts);

    assert_verifies(&handmade(&tsa, vec![]), &provider);
    let agrees = protection(&seq(&[SHA256_ID, ECDSA_SHA256_1]));
    assert_verifies(&handmade(&tsa, vec![agrees.clone()]), &provider);
    // "the same (modulo encoding)": NULL parameters where the signer has none.
    let with_null = [&SHA256_ID[2..], &[0x05, 0x00]].concat();
    let null = protection(&seq(&[&tsp_common::tlv(0x30, &with_null), ECDSA_SHA256_1]));
    assert_verifies(&handmade(&tsa, vec![null]), &provider);

    let other_digest = protection(&seq(&[SHA512_ID, ECDSA_SHA256_1]));
    assert_mismatch(&handmade(&tsa, vec![other_digest]), &provider);
    let other_signature = protection(&seq(&[SHA256_ID, ECDSA_SHA384_1]));
    assert_mismatch(&handmade(&tsa, vec![other_signature]), &provider);
    // Parameters the signer's identifier does not have.
    let curve = [&ECDSA_SHA256_1[2..], &[0x06, 0x03, 0x2b, 0x81, 0x04]].concat();
    let with_parameters = protection(&seq(&[SHA256_ID, &tsp_common::tlv(0xA1, &curve)]));
    assert_mismatch(&handmade(&tsa, vec![with_parameters]), &provider);

    // Section 2: "Exactly one of signatureAlgorithm or macAlgorithm SHALL be present",
    // and a signer's is the signature algorithm.
    let mut as_mac = ECDSA_SHA256_1.to_vec();
    as_mac[0] = 0xA2;
    let mac = protection(&seq(&[SHA256_ID, &as_mac]));
    assert_mismatch(&handmade(&tsa, vec![mac]), &provider);
    let both = protection(&seq(&[SHA256_ID, ECDSA_SHA256_1, &as_mac]));
    assert_mismatch(&handmade(&tsa, vec![both]), &provider);
    let neither = protection(&seq(&[SHA256_ID]));
    assert_mismatch(&handmade(&tsa, vec![neither]), &provider);

    // "MUST include only one instance of the algorithm protection attribute", with "a
    // single attribute value".
    let again = protection(&seq(&[&tsp_common::tlv(0x30, &with_null), ECDSA_SHA256_1]));
    assert_mismatch(&handmade(&tsa, vec![agrees.clone(), again]), &provider);
    let two_values = seq(&[SHA256_ID, ECDSA_SHA256_1]).repeat(2);
    let message = handmade(&tsa, vec![protection(&two_values)]);
    assert_eq!(
        verified(&message, &provider),
        [Err(CMSError::AttributeValueCount), Err(CMSError::AttributeValueCount)]
    );
    let not_a_sequence = handmade(&tsa, vec![protection(&[0x05, 0x00])]);
    for result in verified(&not_a_sequence, &provider) {
        assert!(matches!(result, Err(CMSError::ASN1(_))), "{result:?}");
    }
}

/// `message`, a DER signed-data with one signer and no certificates, with the fields of
/// its `SignerInfo` as `change` leaves them.
fn with_signer_fields(message: &[u8], change: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    use tsp_common::tlv;
    fn split(der: &[u8]) -> (u8, &[u8], &[u8]) {
        let (len, header) = match der[1] {
            0x81 => (der[2] as usize, 3),
            0x82 => ((der[2] as usize) << 8 | der[3] as usize, 4),
            short => (short as usize, 2),
        };
        (der[0], &der[header..header + len], &der[header + len..])
    }
    let (_, info, _) = split(message);
    let (_, content_type, rest) = split(info);
    let (_, explicit, _) = split(rest);
    let (_, signed_data, _) = split(explicit);
    let (_, version, rest) = split(signed_data);
    let (_, digests, rest) = split(rest);
    let (_, encap, rest) = split(rest);
    let (_, signers, _) = split(rest);
    let (_, mut signer, _) = split(signers);
    let mut fields = Vec::new();
    while !signer.is_empty() {
        let (tag, contents, rest) = split(signer);
        fields.push(tlv(tag, contents));
        signer = rest;
    }
    change(&mut fields);
    let signers = tlv(0x31, &tlv(0x30, &fields.concat()));
    let signed_data =
        tsp_common::seq(&[&tlv(0x02, version), &tlv(0x31, digests), &tlv(0x30, encap), &signers]);
    tsp_common::seq(&[&tlv(0x06, content_type), &tlv(0xA0, &signed_data)])
}

/// The identifiers of a `SignerInfo` are outside its signature. With the attribute, an
/// RSASSA-PSS signer whose identifiers are changed is refused for that, and one whose
/// parameters are written another way is still the same signer.
#[test]
fn a_changed_signer_identifier_is_refused_and_another_encoding_is_not() {
    let (pk, sk) = pss_key();
    let provider = KeyVerifierProvider::new(&pk);
    let message = built(&sid(), pss_signer(&sk), &SignerAttributes::new()).unwrap();
    assert_verifies(&message, &provider);
    assert_eq!(with_signer_fields(&message, |_| ()), message);

    // version, sid, digestAlgorithm, signedAttrs, signatureAlgorithm, signature.
    let sha512 = with_signer_fields(&message, |fields| fields[2] = SHA512_ID.to_vec());
    // The stream reader kept no SHA-512 digest, the header not naming one.
    assert_eq!(
        verified(&sha512, &provider),
        [Err(CMSError::AlgorithmProtectionMismatch), Err(CMSError::NoContentDigest)]
    );
    let salt = with_signer_fields(&message, |fields| {
        // saltLength [2] INTEGER 32, the last three octets, as 31.
        let last = fields[4].len() - 1;
        assert_eq!(&fields[4][last - 4..], &[0xA2, 0x03, 0x02, 0x01, 0x20]);
        fields[4][last] = 0x1f;
    });
    assert_mismatch(&salt, &provider);
    let other_algorithm = with_signer_fields(&message, |fields| {
        // sha256WithRSAEncryption with NULL parameters.
        fields[4] = tsp_common::seq(&[
            &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
            &[0x05, 0x00],
        ]);
    });
    assert_mismatch(&other_algorithm, &provider);

    // RFC 6211 Section 3: "A field with a default value MUST compare as identical,
    // independently of whether the value is defaulted or is explicitly provided": the
    // trailer field, [3] INTEGER 1, written out, and the digest with NULL parameters.
    let spelled = with_signer_fields(&message, |fields| {
        let (algorithm, parameters) = fields[4][2..].split_at(11);
        assert_eq!(parameters[0], 0x30);
        let parameters = [&parameters[2..], &[0xA3, 0x03, 0x02, 0x01, 0x01]].concat();
        fields[4] = tsp_common::seq(&[algorithm, &tsp_common::tlv(0x30, &parameters)]);
        fields[2] = tsp_common::tlv(0x30, &[&SHA256_ID[2..], &[0x05, 0x00]].concat());
    });
    assert_ne!(spelled, message);
    assert_verifies(&spelled, &provider);
}

/// Every way of verifying a signer makes the comparison: over a digest of the content,
/// with the hash named, and over content beside the message.
#[test]
fn every_verifier_makes_the_comparison() {
    let tsa = tsp_common::tsa();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    let agrees = protection(&tsp_common::seq(&[SHA256_ID, ECDSA_SHA256_1]));
    let disagrees = protection(&tsp_common::seq(&[SHA256_ID, ECDSA_SHA384_1]));
    let mismatch = Err(CMSError::AlgorithmProtectionMismatch);
    let sha256 = bouncycastle_pkix::operator::oid::ID_SHA256;

    for (attribute, expected) in [(agrees, Ok(())), (disagrees, mismatch)] {
        let message = handmade(&tsa, vec![attribute.clone()]);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let digest = <SHA256 as bouncycastle_core::traits::HashOneShot>::hash(CONTENT);
        assert_eq!(signer.verify_digest(&cms_oid::ID_DATA, &sha256, &digest, &provider), expected);
        assert_eq!(signer.verify::<SHA256, _>(&cms_oid::ID_DATA, CONTENT, &provider), expected);

        // The same signer over no content, which is then beside the message.
        let parts = tsp_common::Handmade {
            e_content_type: cms_oid::ID_DATA,
            content: None,
            attributes: Some(vec![attribute]),
            signers: 1,
        };
        let message = tsp_common::handmade_token(&tsa, &parts);
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        assert_eq!(signed.verify_signer_detached(&signer, &[], &provider), expected);
    }
}

/// A signer that names `algorithm` as its signature algorithm and signs nothing: its
/// messages get as far as the comparison of the identifiers.
struct Named(AlgorithmIdentifier<'static>);

impl ContentSigner for Named {
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        bouncycastle_pkix::operator::digest_identifier::<SHA256>()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; bouncycastle_pkix::operator::MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(bouncycastle_pkix::operator::digest_out::<SHA256>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.0.clone()
    }

    fn max_signature_value_len(&self) -> usize {
        8
    }

    fn do_update(&mut self, _data: &[u8]) {}

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out[..8].fill(0x5a);
        Ok(8)
    }
}

/// `RSASSA-PSS-params` from its fields, each the content of its EXPLICIT tag or absent.
fn pss_params(fields: [Option<Vec<u8>>; 4]) -> Vec<u8> {
    let mut content = Vec::new();
    for (tag, field) in (0xA0u8..).zip(fields) {
        if let Some(field) = field {
            content.extend(tsp_common::tlv(tag, &field));
        }
    }
    tsp_common::tlv(0x30, &content)
}

/// RFC 6211 Section 3 on RSASSA-PSS, whose four parameters all have defaults (SHA-1,
/// MGF1 with SHA-1, a salt of 20 and trailer field 1): "A field with a default value
/// MUST compare as identical, independently of whether the value is defaulted or is
/// explicitly provided". The attribute is signed with one spelling and the `SignerInfo`
/// given another; nothing here signs with SHA-1, so a message that passes the comparison
/// is refused after it, for its signature.
#[test]
fn rsa_pss_defaults_compare_as_their_values() {
    use tsp_common::{oid, seq, tlv};
    let sha1_oid = oid(&bouncycastle_pkix::operator::oid::ID_SHA1);
    let sha256_oid = oid(&bouncycastle_pkix::operator::oid::ID_SHA256);
    let hash = |oid: &[u8], null: bool| seq(&[oid, if null { &[0x05, 0x00] } else { &[] }]);
    let mgf1 = |hash: &[u8]| seq(&[&oid(&x509_oid::ID_MGF1), hash]);
    let int = |n: u8| tlv(0x02, &[n]);
    let sha1 = |null| Some(hash(&sha1_oid, null));
    let mgf1_sha1 = |null| Some(mgf1(&hash(&sha1_oid, null)));

    let defaulted = pss_params([None, None, None, None]);
    assert_eq!(defaulted, [0x30, 0x00]);
    let spelled = pss_params([sha1(true), mgf1_sha1(true), Some(int(20)), Some(int(1))]);
    let without_null = pss_params([sha1(false), mgf1_sha1(false), Some(int(20)), None]);
    let salt_21 = pss_params([None, None, Some(int(21)), None]);
    let sha256 = pss_params([Some(hash(&sha256_oid, true)), None, None, None]);
    let mgf1_sha256 = pss_params([None, Some(mgf1(&hash(&sha256_oid, true))), None, None]);
    let trailer_2 = pss_params([None, None, None, Some(int(2))]);

    let identifier = |parameters: &[u8]| seq(&[&oid(&x509_oid::ID_RSASSA_PSS), parameters]);
    let (pk, _) = pss_key();
    let provider = KeyVerifierProvider::new(&pk);
    // Whether the message whose attribute was signed over `signed` compares as the same
    // with `in_signer` as its SignerInfo's signature algorithm.
    let same = |signed: &[u8], in_signer: &[u8]| {
        let parameters: &'static [u8] = signed.to_vec().leak();
        let algorithm = AlgorithmIdentifier {
            algorithm: x509_oid::ID_RSASSA_PSS,
            parameters: Some(AlgorithmParameters::Unknown(Any::from_der(parameters).unwrap())),
        };
        let message = built(&sid(), Named(algorithm), &SignerAttributes::new()).unwrap();
        let message = with_signer_fields(&message, |fields| {
            assert_eq!(fields[4], identifier(signed));
            fields[4] = in_signer.to_vec();
        });
        let [whole, stream] = verified(&message, &provider);
        assert!(whole.is_err() && stream.is_err());
        let mismatch = Err(CMSError::AlgorithmProtectionMismatch);
        assert_eq!(whole == mismatch, stream == mismatch);
        whole != mismatch
    };

    // `30 00` in the attribute, the values in the SignerInfo, and the other way round.
    for (a, b) in [(&defaulted, &spelled), (&defaulted, &without_null), (&spelled, &without_null)] {
        assert!(same(a, &identifier(a)));
        assert!(same(a, &identifier(b)));
        assert!(same(b, &identifier(a)));
    }
    // A value that is not the default is another algorithm, on either side.
    for other in [&salt_21, &sha256, &mgf1_sha256, &trailer_2] {
        assert!(!same(&defaulted, &identifier(other)));
        assert!(!same(other, &identifier(&defaulted)));
        assert!(!same(&spelled, &identifier(other)));
    }
    // No parameters at all are not `RSASSA-PSS-params` with every default.
    assert!(!same(&defaulted, &identifier(&[])));
    assert!(!same(&defaulted, &identifier(&[0x05, 0x00])));
}
