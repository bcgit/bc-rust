//! PKI messages made and read here: protection by signature and by MAC, the bodies, and
//! what is refused.
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

use super::ber_common;
use super::pbmac1_common;
use super::tsp_common as common;

use bouncycastle_core::errors::{MACError, SignatureError};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Config, GeneralizedTime, Int, Null, OctetString, SequenceOf, UTF8String, encode_to_slice,
};
use bouncycastle_pkix::cmp::{
    CMPError, CertOrEncCert, CertRepMessage, CertResponse, CertStatus, CertifiedKeyPair,
    ErrorMsgContent, InfoTypeAndValue, PKIBody, PKIFailureInfo, PKIFreeText, PKIHeader, PKIMessage,
    PKIMessageBuilder, PKIMessages, PKIStatus, PKIStatusInfo, PollRep, PollReq, ProtectedPart,
    Pvno, RevDetails, oid,
};
use bouncycastle_pkix::crmf::{CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA256, MACCalculator, PBMAC1Calculator, PasswordBasedMACCalculator,
    PasswordMACVerifierProvider,
};
use bouncycastle_pkix::operator::{DeterministicKeySigner, KeyVerifierProvider, Password};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate, GeneralName, NameBuilder};
use bouncycastle_rng::DefaultRNG;
use common::{TSA_EC_CERTIFICATE, pem_der};

type Sk = ECDSAPrivateKey<P256, SHA256>;
type Pk = ECDSAPublicKey<P256, SHA256>;

fn key_pair() -> (Pk, Sk) {
    Sk::generate(&mut DefaultRNG::default()).unwrap()
}

fn general_name<'s>(scratch: &'s mut [u8], common_name: &str) -> GeneralName<'s> {
    GeneralName::DirectoryName(
        NameBuilder::new(scratch).with_common_name(common_name).finish().unwrap(),
    )
}

fn secret(bytes: &[u8]) -> Password {
    Password::from_bytes(bytes).unwrap()
}

/// A signed certificate request message for a fresh key.
fn cert_req_msg() -> Vec<u8> {
    let (pk, sk) = key_pair();
    let (mut spki, mut subject) = ([0u8; 128], [0u8; 64]);
    let subject = NameBuilder::new(&mut subject).with_common_name("example.org").finish().unwrap();
    let template =
        CertTemplate::new().with_subject(subject).with_public_key(pk.to_spki(&mut spki).unwrap());
    CertReqMsgBuilder::new(Int::new(&[0]).unwrap(), template)
        .sign(DeterministicKeySigner::new(&sk).unwrap())
        .unwrap()
}

const TRANSACTION: [u8; 16] = [0x11; 16];
const NONCE: [u8; 16] = [0x22; 16];

fn header<'a>(sender: GeneralName<'a>, recipient: GeneralName<'a>) -> PKIHeader<'a> {
    PKIHeader::new(Pvno::cmp2000, sender, recipient)
        .with_message_time(GeneralizedTime::new(2026, 12, 11, 10, 0, 0, 0).unwrap())
        .with_transaction_id(&TRANSACTION)
        .with_sender_nonce(&NONCE)
}

const SIGNATURE_FAILED: CMPError = CMPError::Signature(SignatureError::SignatureVerificationFailed);

#[test]
fn an_initialization_request_is_signed_and_verified() {
    let (pk, sk) = key_pair();
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let request = cert_req_msg();
    let requests = [CertReqMsg::from_der(&request).unwrap()];
    let body = PKIBody::ir(CertReqMessages::from_slice(&requests));
    let header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"));
    let builder = PKIMessageBuilder::new(header, body);
    let der = builder.sign(DeterministicKeySigner::new(&sk).unwrap()).unwrap();

    let message = PKIMessage::from_der(&der).unwrap();
    assert!(message.is_protected());
    assert_eq!(message.header().pvno, Pvno::cmp2000);
    assert_eq!(message.header().transaction_id, Some(OctetString::new(&TRANSACTION)));
    assert_eq!(message.header().sender_nonce, Some(OctetString::new(&NONCE)));
    assert!(message.header().recip_nonce.is_none());
    assert!(message.header().protection_alg.is_some());
    assert!(message.extra_certs.is_none());
    assert_eq!(message.body().kind(), 0);
    let PKIBody::ir(read) = message.body() else { panic!("{:?}", message.body()) };
    let read: Vec<_> = read.iter().map(Result::unwrap).collect();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].cert_req.raw, requests[0].cert_req.raw);
    message.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();

    // The signature is over the DER of the ProtectedPart.
    let part = ProtectedPart { header: message.header().clone(), body: message.body().clone() };
    let mut encoded = vec![0u8; der.len()];
    let encoded = encode_to_slice(&part, &mut encoded).unwrap();
    assert_eq!(&encoded[encoded.len() - message.body.raw.len()..], message.body.raw);

    // Another key, a changed header, a changed body.
    let (other, _) = key_pair();
    assert_eq!(message.verify_signature(&KeyVerifierProvider::new(&other)), Err(SIGNATURE_FAILED));
    for target in [&TRANSACTION[..], b"example.org"] {
        let mut changed = der.clone();
        let at = changed.windows(target.len()).position(|w| w == target).unwrap();
        changed[at] ^= 1;
        let message = PKIMessage::from_der(&changed).unwrap();
        assert_eq!(message.verify_signature(&KeyVerifierProvider::new(&pk)), Err(SIGNATURE_FAILED));
    }
    // A MAC verifier does not serve a signature algorithm.
    let password = secret(b"secret");
    assert_eq!(
        message.verify_mac(&PasswordMACVerifierProvider::new(&password)),
        Err(CMPError::PKIX(PKIXError::AlgorithmMismatch))
    );

    // `sign_out` writes the same message, and leaves a buffer that is too small zeroized.
    let mut out = vec![0xFFu8; der.len() + 200];
    let len = builder.sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut out).unwrap();
    assert_eq!(&out[..len], &der[..]);
    let mut small = [0xFFu8; 64];
    let refused = builder.sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut small);
    assert!(matches!(refused, Err(CMPError::ASN1(_))));
    assert_eq!(small, [0u8; 64]);
}

#[test]
fn a_message_is_protected_by_a_mac() {
    let password = secret(b"shared out of band");
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"))
            .with_sender_kid(b"reference number");
    let builder = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null));

    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    let with_pbm = builder.protect_mac(pbm).unwrap();
    let mut scratch = [0u8; 128];
    let iterations = 1000;
    let pbmac1 =
        PBMAC1Calculator::<SHA256>::new(&password, &[7; 16], iterations, &mut scratch).unwrap();
    let mut out = [0xFFu8; 512];
    let len = builder.protect_mac_out(pbmac1, &mut out).unwrap();
    assert!(out[len..].iter().all(|b| *b == 0));
    let with_pbmac1 = out[..len].to_vec();

    let failed = Err(CMPError::MAC(MACError::VerificationFailed));
    for der in [&with_pbm, &with_pbmac1] {
        let message = PKIMessage::from_der(der).unwrap();
        assert_eq!(message.header().sender_kid, Some(OctetString::new(b"reference number")));
        assert!(matches!(message.body(), PKIBody::pkiconf(Null)));
        message.verify_mac(&PasswordMACVerifierProvider::new(&password)).unwrap();
        let other = secret(b"another secret");
        assert_eq!(message.verify_mac(&PasswordMACVerifierProvider::new(&other)), failed);
        // A signature verifier does not serve a MAC algorithm.
        let (pk, _) = key_pair();
        assert_eq!(
            message.verify_signature(&KeyVerifierProvider::new(&pk)),
            Err(CMPError::PKIX(PKIXError::AlgorithmMismatch))
        );
        // A changed header.
        let mut changed = der.to_vec();
        let at = changed.windows(16).position(|w| w == TRANSACTION).unwrap();
        changed[at] ^= 1;
        let message = PKIMessage::from_der(&changed).unwrap();
        assert_eq!(message.verify_mac(&PasswordMACVerifierProvider::new(&password)), failed);
    }

    // A buffer too small is left zeroized.
    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    let mut small = [0xFFu8; 64];
    assert!(matches!(builder.protect_mac_out(pbm, &mut small), Err(CMPError::ASN1(_))));
    assert_eq!(small, [0u8; 64]);
}

/// PBMAC1's key is of the length the sender chose, from 20 to 64 octets, and the
/// parameters that name it are in the header, which the MAC is over (RFC 9810 Section
/// 5.1.3): a changed `keyLength` is a MAC that does not verify, also where the key of the
/// changed length is the same HMAC key.
#[test]
fn a_pbmac1_key_of_the_length_the_sender_chose_verifies() {
    use pbmac1_common::{ChosenKeyLength, pbkdf2, salt_with_a_zero_33rd_octet, with_key_length};

    const SECRET: &[u8] = b"shared out of band";
    let password = secret(SECRET);
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"));
    let builder = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null));
    let failed = Err(CMPError::MAC(MACError::VerificationFailed));
    let protected = |key_len| {
        let mut parameters = Vec::new();
        let mac = ChosenKeyLength::new(SECRET, &[7; 16], key_len, &mut parameters);
        builder.protect_mac(mac).unwrap()
    };

    // 32 is the output length of HMAC with SHA-256.
    for key_len in [20, 32, 48, 64] {
        let der = protected(key_len);
        let message = PKIMessage::from_der(&der).unwrap();
        let verified = message.verify_mac(&PasswordMACVerifierProvider::new(&password));
        assert_eq!(verified, Ok(()), "{key_len}");
        let other = secret(b"another secret");
        let verified = message.verify_mac(&PasswordMACVerifierProvider::new(&other));
        assert_eq!(verified, failed, "{key_len}");
    }
    for key_len in [19, 65] {
        let der = protected(key_len);
        let message = PKIMessage::from_der(&der).unwrap();
        assert_eq!(
            message.verify_mac(&PasswordMACVerifierProvider::new(&password)),
            Err(CMPError::PKIX(PKIXError::NotAcceptedByPolicy)),
            "{key_len}"
        );
    }

    // What `PBMAC1Calculator` writes, 32, made 33 under a salt whose 33rd octet is zero.
    let salt = salt_with_a_zero_33rd_octet(SECRET);
    let (longer, key) = (pbkdf2(SECRET, &salt, 33), pbkdf2(SECRET, &salt, 32));
    assert_eq!((&longer[..32], longer[32]), (&key[..], 0));
    let mut scratch = [0u8; 128];
    let iterations = pbmac1_common::ITERATIONS;
    let pbmac1 =
        PBMAC1Calculator::<SHA256>::new(&password, &salt, iterations, &mut scratch).unwrap();
    let der = builder.protect_mac(pbmac1).unwrap();
    let message = PKIMessage::from_der(&der).unwrap();
    assert_eq!(message.verify_mac(&PasswordMACVerifierProvider::new(&password)), Ok(()));
    let altered = with_key_length(&der, 32, 33);
    let message = PKIMessage::from_der(&altered).unwrap();
    assert_eq!(message.verify_mac(&PasswordMACVerifierProvider::new(&password)), failed);
}

#[test]
fn a_message_without_protection_is_not_verified() {
    let (pk, sk) = key_pair();
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"));
    let builder = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null));
    let mut out = [0u8; 512];
    let len = builder.encode_out(&mut out).unwrap();
    let message = PKIMessage::from_der(&out[..len]).unwrap();
    assert!(!message.is_protected());
    assert!(message.header().protection_alg.is_none());
    let provider = KeyVerifierProvider::new(&pk);
    assert_eq!(message.verify_signature(&provider), Err(CMPError::NotProtected));
    let password = secret(b"secret");
    assert_eq!(
        message.verify_mac(&PasswordMACVerifierProvider::new(&password)),
        Err(CMPError::NotProtected)
    );
    // `[19]` explicit around NULL ends an unprotected pkiconf.
    assert_eq!(&out[len - 4..len], [0xB3, 0x02, 0x05, 0x00]);

    // Protection without an algorithm, an algorithm without protection, and a message
    // built and not decoded.
    let der = builder.sign(DeterministicKeySigner::new(&sk).unwrap()).unwrap();
    let signed = PKIMessage::from_der(&der).unwrap();
    let mut no_alg = signed.clone();
    no_alg.header.value.protection_alg = None;
    assert_eq!(no_alg.verify_signature(&provider), Err(CMPError::NotProtected));
    let mut no_protection = signed.clone();
    no_protection.protection = None;
    assert_eq!(no_protection.verify_signature(&provider), Err(CMPError::NotProtected));
    let mut built = signed.clone();
    built.body.raw = &[];
    assert_eq!(built.verify_signature(&provider), Err(CMPError::PKIX(PKIXError::NoSignedBytes)));
    signed.verify_signature(&provider).unwrap();
}

#[test]
fn a_response_carries_the_certificate_and_extra_certificates() {
    let (pk, sk) = key_pair();
    let certificate = pem_der(TSA_EC_CERTIFICATE);
    let issued = Certificate::from_der(&certificate).unwrap();
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let responses = [CertResponse {
        cert_req_id: Int::new(&[0]).unwrap(),
        status: PKIStatusInfo::accepted(),
        certified_key_pair: Some(CertifiedKeyPair {
            cert_or_enc_cert: CertOrEncCert::Certificate(issued.clone()),
            private_key: None,
            publication_info: None,
        }),
        rsp_info: None,
    }];
    let certificates = [issued.clone()];
    let body = PKIBody::ip(CertRepMessage {
        ca_pubs: Some(SequenceOf::from_slice(&certificates)),
        response: SequenceOf::from_slice(&responses),
    });
    let header =
        header(general_name(&mut sender, "the CA"), general_name(&mut recipient, "requester"))
            .with_recip_nonce(&NONCE);
    let der = PKIMessageBuilder::new(header, body)
        .with_extra_certs(&certificates)
        .sign(DeterministicKeySigner::new(&sk).unwrap())
        .unwrap();

    let message = PKIMessage::from_der(&der).unwrap();
    message.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    assert_eq!(message.header().recip_nonce, Some(OctetString::new(&NONCE)));
    let extra: Vec<_> = message.extra_certs.as_ref().unwrap().iter().map(Result::unwrap).collect();
    assert_eq!(extra.len(), 1);
    assert_eq!(extra[0].tbs_raw(), issued.tbs_raw());
    let PKIBody::ip(reply) = message.body() else { panic!("{:?}", message.body()) };
    assert_eq!(reply.ca_pubs.as_ref().unwrap().iter().count(), 1);
    let response = reply.response.iter().next().unwrap().unwrap();
    assert_eq!(response.status.status, PKIStatus::accepted);
    assert!(response.status.status.is_granted());
    let Some(CertifiedKeyPair { cert_or_enc_cert: CertOrEncCert::Certificate(read), .. }) =
        response.certified_key_pair
    else {
        panic!("no certificate")
    };
    assert_eq!(read.tbs_raw(), issued.tbs_raw());
}

/// `encode` gives the octets `encode_out` writes and no more, with extra certificates and
/// without, and its error for a value that cannot be encoded.
#[test]
fn an_unprotected_message_is_encoded_into_a_vec() {
    let certificate = pem_der(TSA_EC_CERTIFICATE);
    let certificates = [Certificate::from_der(&certificate).unwrap()];
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header =
        header(general_name(&mut sender, "the CA"), general_name(&mut recipient, "requester"));
    let error = ErrorMsgContent::new(PKIStatusInfo::accepted());
    let plain = PKIMessageBuilder::new(header.clone(), PKIBody::error(error.clone()));
    let with_certs = plain.clone().with_extra_certs(&certificates);
    let mut out = [0u8; 2048];
    for builder in [&plain, &with_certs] {
        let len = builder.encode_out(&mut out).unwrap();
        let der = builder.encode().unwrap();
        assert_eq!(der, out[..len]);
        let message = PKIMessage::from_der(&der).unwrap();
        assert!(!message.is_protected());
        assert!(matches!(message.body(), PKIBody::error(_)));
    }
    let der = with_certs.encode().unwrap();
    let extra = PKIMessage::from_der(&der).unwrap().extra_certs;
    assert_eq!(extra.unwrap().iter().count(), 1);
    assert!(plain.encode().unwrap().len() < with_certs.encode().unwrap().len());

    // `CertReqMessages` is `SIZE (1..MAX)`.
    let empty = PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&[])));
    let refused = empty.encode_out(&mut out).unwrap_err();
    assert!(matches!(refused, CMPError::ASN1(_)), "{refused:?}");
    assert_eq!(empty.encode(), Err(refused));
}

/// A body through an unprotected message and back.
fn round_trip(body: PKIBody<'_>, check: impl FnOnce(&PKIBody<'_>)) {
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header =
        header(general_name(&mut sender, "one side"), general_name(&mut recipient, "the other"));
    let kind = body.kind();
    let mut out = [0u8; 2048];
    let builder = PKIMessageBuilder::new(header, body);
    let len = builder.encode_out(&mut out).unwrap();
    assert_eq!(builder.encode().unwrap(), out[..len]);
    let message = PKIMessage::from_der(&out[..len]).unwrap();
    assert_eq!(message.body().kind(), kind);
    // The body's tag is context-specific, constructed, and its kind.
    assert_eq!(message.body.raw[0], 0xA0 | kind);
    check(message.body());
}

#[test]
fn the_other_bodies_round_trip() {
    let mut bits = [0u8; 8];
    let fail_info = PKIFailureInfo::from_bits(
        PKIFailureInfo::badPOP | PKIFailureInfo::duplicateCertReq,
        &mut bits,
    )
    .unwrap();
    let text = [UTF8String::new("the proof did not verify")];
    let status = PKIStatusInfo::rejection(fail_info.clone())
        .with_status_string(PKIFreeText::from_slice(&text));
    round_trip(PKIBody::error(ErrorMsgContent::new(status.clone())), |body| {
        let PKIBody::error(error) = body else { panic!("{body:?}") };
        assert_eq!(error.pki_status_info.status, PKIStatus::rejection);
        let info = error.pki_status_info.fail_info.as_ref().unwrap();
        assert!(info.has(PKIFailureInfo::badPOP));
        assert!(info.has(PKIFailureInfo::duplicateCertReq));
        assert!(!info.has(PKIFailureInfo::badAlg));
        assert_eq!(info.bits(), PKIFailureInfo::badPOP | PKIFailureInfo::duplicateCertReq);
        let text = error.pki_status_info.status_string.as_ref().unwrap();
        assert_eq!(text.iter().next().unwrap().unwrap().as_str(), "the proof did not verify");
    });

    let confirmations = [CertStatus {
        cert_hash: OctetString::new(&[0xAB; 32]),
        cert_req_id: Int::new(&[0]).unwrap(),
        status_info: None,
        hash_alg: None,
    }];
    round_trip(PKIBody::certConf(SequenceOf::from_slice(&confirmations)), |body| {
        let PKIBody::certConf(read) = body else { panic!("{body:?}") };
        let read = read.iter().next().unwrap().unwrap();
        assert_eq!(read.cert_hash.as_bytes(), [0xAB; 32]);
        assert!(read.status_info.is_none() && read.hash_alg.is_none());
    });

    let minus_one = Int::new(&[0xFF]).unwrap();
    let asked = [PollReq { cert_req_id: minus_one.clone() }];
    round_trip(PKIBody::pollReq(SequenceOf::from_slice(&asked)), |body| {
        let PKIBody::pollReq(read) = body else { panic!("{body:?}") };
        assert_eq!(read.iter().next().unwrap().unwrap(), asked[0]);
    });
    let wait =
        [PollRep { cert_req_id: minus_one, check_after: Int::new(&[60]).unwrap(), reason: None }];
    round_trip(PKIBody::pollRep(SequenceOf::from_slice(&wait)), |body| {
        let PKIBody::pollRep(read) = body else { panic!("{body:?}") };
        assert_eq!(read.iter().next().unwrap().unwrap().check_after, Int::new(&[60]).unwrap());
    });

    let asked = [InfoTypeAndValue::new(oid::ID_IT_CA_CERTS)];
    round_trip(PKIBody::genm(SequenceOf::from_slice(&asked)), |body| {
        let PKIBody::genm(read) = body else { panic!("{body:?}") };
        let read = read.iter().next().unwrap().unwrap();
        assert_eq!(read, asked[0]);
        assert!(read.value_as::<Null>().unwrap().is_none());
    });
    let mut scratch = [0u8; 8];
    let answer =
        [InfoTypeAndValue::with_value(oid::ID_IT_IMPLICIT_CONFIRM, &Null, &mut scratch).unwrap()];
    round_trip(PKIBody::genp(SequenceOf::from_slice(&answer)), |body| {
        let PKIBody::genp(read) = body else { panic!("{body:?}") };
        let read = read.iter().next().unwrap().unwrap();
        assert_eq!(read.value_as::<Null>().unwrap(), Some(Null));
        assert!(matches!(read.value_as::<Int<'_>>(), Err(CMPError::ASN1(_))));
    });

    let mut issuer = [0u8; 64];
    let issuer = NameBuilder::new(&mut issuer).with_common_name("the CA").finish().unwrap();
    let revoke = [RevDetails {
        cert_details: CertTemplate::new()
            .with_issuer(issuer.clone())
            .with_serial_number(Int::new(&[0x12, 0x34]).unwrap()),
        crl_entry_details: None,
    }];
    round_trip(PKIBody::rr(SequenceOf::from_slice(&revoke)), |body| {
        let PKIBody::rr(read) = body else { panic!("{body:?}") };
        let read = read.iter().next().unwrap().unwrap();
        assert_eq!(read.cert_details.issuer, Some(issuer.clone()));
        assert_eq!(read.cert_details.serial_number, Some(Int::new(&[0x12, 0x34]).unwrap()));
    });
}

#[test]
fn nested_messages_keep_their_own_protection() {
    let (pk, sk) = key_pair();
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let inner_header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"));
    let inner = PKIMessageBuilder::new(inner_header, PKIBody::pkiconf(Null))
        .sign(DeterministicKeySigner::new(&sk).unwrap())
        .unwrap();
    let messages = [PKIMessage::from_der(&inner).unwrap()];

    let (ra_pk, ra_sk) = key_pair();
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let outer_header =
        header(general_name(&mut sender, "the RA"), general_name(&mut recipient, "the CA"));
    let outer =
        PKIMessageBuilder::new(outer_header, PKIBody::nested(PKIMessages::from_slice(&messages)))
            .sign(DeterministicKeySigner::new(&ra_sk).unwrap())
            .unwrap();

    let message = PKIMessage::from_der(&outer).unwrap();
    message.verify_signature(&KeyVerifierProvider::new(&ra_pk)).unwrap();
    let PKIBody::nested(nested) = message.body() else { panic!("{:?}", message.body()) };
    let nested = nested.iter().next().unwrap().unwrap();
    nested.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    assert_eq!(nested.verify_signature(&KeyVerifierProvider::new(&ra_pk)), Err(SIGNATURE_FAILED));
}

#[test]
fn values_the_syntax_does_not_have_are_refused() {
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header = PKIHeader::new(
        Pvno::cmp2021,
        general_name(&mut sender, "a"),
        general_name(&mut recipient, "b"),
    );
    let mut out = [0u8; 256];
    let len = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null)).encode_out(&mut out).unwrap();
    let der = &mut out[..len];
    assert_eq!(PKIMessage::from_der(der).unwrap().header().pvno, Pvno::cmp2021);
    // The pvno is the header's first field: 30 len 30 len 02 01 03.
    assert_eq!(&der[4..7], [0x02, 0x01, 0x03]);
    der[6] = 4;
    assert!(matches!(PKIMessage::from_der(der), Err(CMPError::ASN1(_))));
    der[6] = 0;
    assert!(matches!(PKIMessage::from_der(der), Err(CMPError::ASN1(_))));
    der[6] = 1;
    assert_eq!(PKIMessage::from_der(der).unwrap().header().pvno, Pvno::cmp1999);
    // A body tag past pollRep.
    der[len - 4] = 0xBB;
    assert!(matches!(PKIMessage::from_der(der), Err(CMPError::ASN1(_))));

    // A failure bit the syntax does not name cannot be made.
    let mut bits = [0u8; 8];
    assert!(matches!(
        PKIFailureInfo::from_bits(1 << 27, &mut bits),
        Err(CMPError::InvalidForCreation(_))
    ));
    assert!(PKIFailureInfo::from_bits(PKIFailureInfo::ALL, &mut bits).is_ok());
    assert!(!PKIStatus::rejection.is_granted() && PKIStatus::grantedWithMods.is_granted());
}

#[test]
fn general_information_is_found_by_its_identifier() {
    let (mut sender, mut recipient, mut scratch) = ([0u8; 64], [0u8; 64], [0u8; 8]);
    let info = [
        InfoTypeAndValue::with_value(oid::ID_IT_IMPLICIT_CONFIRM, &Null, &mut scratch).unwrap(),
        InfoTypeAndValue::new(oid::ID_IT_CERT_PROFILE),
    ];
    let header = PKIHeader::new(
        Pvno::cmp2000,
        general_name(&mut sender, "a"),
        general_name(&mut recipient, "b"),
    )
    .with_general_info(&info);
    let mut out = [0u8; 256];
    let len = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null)).encode_out(&mut out).unwrap();
    let message = PKIMessage::from_der(&out[..len]).unwrap();
    let found = message.header().general_info(&oid::ID_IT_IMPLICIT_CONFIRM).unwrap();
    assert!(matches!(found, Some(Some(_))));
    assert_eq!(message.header().general_info(&oid::ID_IT_CERT_PROFILE).unwrap(), Some(None));
    assert_eq!(message.header().general_info(&oid::ID_IT_CA_CERTS).unwrap(), None);
}

/// A changed body under a MAC, a message cut short, and a failure bit's encoding.
#[test]
fn a_changed_body_and_a_truncated_message_are_refused() {
    use bouncycastle_pkix::cmp::{InfoTypeAndValue, oid};
    let password = secret(b"shared out of band");
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"));
    let ask = [InfoTypeAndValue::new(oid::ID_IT_CA_CERTS)];
    let mut scratch = [0u8; 128];
    let iterations = 1000;
    let mac =
        PBMAC1Calculator::<SHA256>::new(&password, &[7; 16], iterations, &mut scratch).unwrap();
    let der = PKIMessageBuilder::new(header, PKIBody::genm(SequenceOf::from_slice(&ask)))
        .protect_mac(mac)
        .unwrap();
    let provider = PasswordMACVerifierProvider::new(&password);
    PKIMessage::from_der(&der).unwrap().verify_mac(&provider).unwrap();

    // id-it-caCerts { id-it 17 } becomes id-it-suppLangTags { id-it 16 }: still a message.
    let id_it_17 = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x04, 0x11];
    let at = der.windows(id_it_17.len()).position(|w| w == id_it_17).unwrap();
    let mut changed = der.clone();
    changed[at + 9] = 0x10;
    let message = PKIMessage::from_der(&changed).unwrap();
    assert_eq!(message.verify_mac(&provider), Err(CMPError::MAC(MACError::VerificationFailed)));

    for len in [0, 1, 4, at, der.len() - 1] {
        assert!(matches!(PKIMessage::from_der(&der[..len]), Err(CMPError::ASN1(_))), "{len}");
    }
    let mut longer = der.clone();
    longer.push(0);
    assert!(matches!(PKIMessage::from_der(&longer), Err(CMPError::ASN1(_))));

    // badPOP is bit 9 and duplicateCertReq bit 26 (RFC 9810 Appendix F), as named bits.
    let encoded = |bits| {
        let mut scratch = [0u8; 8];
        let info = PKIFailureInfo::from_bits(bits, &mut scratch).unwrap();
        let mut out = [0u8; 16];
        encode_to_slice(&info, &mut out).unwrap().to_vec()
    };
    assert_eq!(encoded(PKIFailureInfo::badPOP), [0x03, 0x03, 0x06, 0x00, 0x40]);
    assert_eq!(
        encoded(PKIFailureInfo::duplicateCertReq),
        [0x03, 0x05, 0x05, 0x00, 0x00, 0x00, 0x20]
    );
}

/// The protection is over the DER encoding of the header and body (RFC 9810 Section
/// 5.1.3), whatever encoding the message arrives in.
#[test]
fn a_message_in_ber_is_verified_over_its_der_form() {
    let (pk, sk) = key_pair();
    let password = secret(b"shared out of band");
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let request = cert_req_msg();
    let requests = [CertReqMsg::from_der(&request).unwrap()];
    let header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"));
    let signed =
        PKIMessageBuilder::new(header.clone(), PKIBody::ir(CertReqMessages::from_slice(&requests)))
            .sign(DeterministicKeySigner::new(&sk).unwrap())
            .unwrap();
    let mut scratch = [0u8; 128];
    let pbm =
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, &mut scratch).unwrap();
    let with_mac = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null)).protect_mac(pbm).unwrap();

    let verify = |message: &PKIMessage<'_>, mac: bool| match mac {
        true => message.verify_mac(&PasswordMACVerifierProvider::new(&password)),
        false => message.verify_signature(&KeyVerifierProvider::new(&pk)),
    };
    for (der, mac) in [(&signed, false), (&with_mac, true)] {
        let ber = ber_common::ber_of(der);
        assert!(PKIMessage::from_der(&ber).is_err());
        let message = PKIMessage::from_ber_with(&ber, &Config::BER).unwrap();
        assert_ne!(message.header.raw, PKIMessage::from_der(der).unwrap().header.raw);
        verify(&message, mac).unwrap();

        let mut changed = ber.clone();
        let at = changed.windows(16).position(|w| w == TRANSACTION).unwrap();
        changed[at] ^= 1;
        let message = PKIMessage::from_ber_with(&changed, &Config::BER).unwrap();
        let refused = verify(&message, mac);
        if mac {
            assert!(matches!(refused, Err(CMPError::MAC(_))));
        } else {
            assert!(matches!(refused, Err(CMPError::Signature(_))));
        }
    }
}

/// A MAC over the header and body as they were read, in an encoding that is not DER, is
/// refused unless the provider says it accepts that.
#[test]
fn a_mac_over_a_message_as_read_is_accepted_only_when_asked_for() {
    use bouncycastle_pkix::operator::AcceptAsRead;
    use bouncycastle_pkix::operator::mac::MACCalculator;
    let password = secret(b"shared out of band");
    let (mut sender, mut recipient) = ([0u8; 64], [0u8; 64]);
    let header =
        header(general_name(&mut sender, "requester"), general_name(&mut recipient, "the CA"));
    let calculator = |scratch| {
        PasswordBasedMACCalculator::<SHA256>::new(&password, &[7; 16], 1000, scratch).unwrap()
    };
    let mut scratch = [0u8; 128];
    let der = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null))
        .protect_mac(calculator(&mut scratch))
        .unwrap();
    let mut ber = ber_common::ber_of(&der);
    let over_der = {
        let message = PKIMessage::from_ber_with(&ber, &Config::BER).unwrap();
        message.protection.as_ref().unwrap().data().to_vec()
    };

    // The same MAC over a SEQUENCE of the header and body as they are in `ber`.
    let over_read = {
        let message = PKIMessage::from_ber_with(&ber, &Config::BER).unwrap();
        let (header, body) = (message.header.raw, message.body.raw);
        // Between 128 and 255 octets, so the length is `81` and one octet.
        let len = u8::try_from(header.len() + body.len()).unwrap();
        assert!(len >= 0x80);
        let mut scratch = [0u8; 128];
        let mut mac = calculator(&mut scratch);
        mac.do_update(&[0x30, 0x81, len]);
        mac.do_update(header);
        mac.do_update(body);
        let mut value = [0u8; 32];
        mac.do_final_out(&mut value).unwrap();
        value
    };
    assert_ne!(over_der, over_read);
    let at = ber.windows(32).position(|w| w == over_der).unwrap();
    ber[at..at + 32].copy_from_slice(&over_read);

    let message = PKIMessage::from_ber_with(&ber, &Config::BER).unwrap();
    let provider = PasswordMACVerifierProvider::new(&password);
    assert!(matches!(message.verify_mac(&provider), Err(CMPError::MAC(_))));
    message.verify_mac(&AcceptAsRead::new(PasswordMACVerifierProvider::new(&password))).unwrap();

    // Asked for or not, another MAC is refused.
    ber[at] ^= 1;
    let message = PKIMessage::from_ber_with(&ber, &Config::BER).unwrap();
    let accepting = AcceptAsRead::new(PasswordMACVerifierProvider::new(&password));
    assert!(matches!(message.verify_mac(&accepting), Err(CMPError::MAC(_))));
}

/// Each constructor is the value with the fields it does not take absent.
#[test]
fn the_constructors_leave_the_optional_fields_absent() {
    use bouncycastle_pkix::asn1::encode_to_vec;
    use bouncycastle_pkix::cmp::RevRepContent;

    let certificate = pem_der(TSA_EC_CERTIFICATE);
    let issued = Certificate::from_der(&certificate).unwrap();
    let id = || Int::new(&[0x07]).unwrap();

    let pair = CertifiedKeyPair {
        cert_or_enc_cert: CertOrEncCert::Certificate(issued.clone()),
        private_key: None,
        publication_info: None,
    };
    let by_hand = encode_to_vec(&pair).unwrap();
    assert_eq!(encode_to_vec(&CertifiedKeyPair::certificate(issued.clone())).unwrap(), by_hand);

    let accepted = CertResponse {
        cert_req_id: id(),
        status: PKIStatusInfo::accepted(),
        certified_key_pair: Some(pair),
        rsp_info: None,
    };
    let by_hand = encode_to_vec(&accepted).unwrap();
    let made = CertResponse::accepted(id(), issued.clone());
    assert_eq!(encode_to_vec(&made).unwrap(), by_hand);
    assert_eq!(made.status.status, PKIStatus::accepted);

    let mut bits = [0u8; 8];
    let rejection = PKIStatusInfo::rejection(
        PKIFailureInfo::from_bits(PKIFailureInfo::badRequest, &mut bits).unwrap(),
    );
    let rejection = || rejection.clone();
    let rejected = CertResponse {
        cert_req_id: id(),
        status: rejection(),
        certified_key_pair: None,
        rsp_info: None,
    };
    let by_hand = encode_to_vec(&rejected).unwrap();
    let made = CertResponse::rejected(id(), rejection());
    assert_eq!(encode_to_vec(&made).unwrap(), by_hand);
    assert!(made.certified_key_pair.is_none());
    assert_ne!(by_hand, encode_to_vec(&accepted).unwrap());

    let responses = [accepted, rejected];
    let by_hand = CertRepMessage { ca_pubs: None, response: SequenceOf::from_slice(&responses) };
    let made = CertRepMessage::new(SequenceOf::from_slice(&responses));
    assert_eq!(encode_to_vec(&made).unwrap(), encode_to_vec(&by_hand).unwrap());
    assert_eq!(made.response.len(), 2);

    let template = || CertTemplate::new().with_serial_number(Int::new(&[0x12, 0x34]).unwrap());
    let by_hand = RevDetails { cert_details: template(), crl_entry_details: None };
    let made = RevDetails::new(template());
    assert_eq!(encode_to_vec(&made).unwrap(), encode_to_vec(&by_hand).unwrap());

    let statuses = [PKIStatusInfo::accepted(), rejection()];
    let by_hand =
        RevRepContent { status: SequenceOf::from_slice(&statuses), rev_certs: None, crls: None };
    let made = RevRepContent::new(SequenceOf::from_slice(&statuses));
    assert_eq!(encode_to_vec(&made).unwrap(), encode_to_vec(&by_hand).unwrap());
    assert_eq!(made.status.len(), 2);
}

/// A MAC calculator that wrote nothing protects nothing.
#[test]
fn a_mac_of_nothing_is_not_written() {
    struct Silent(usize, u8);
    impl MACCalculator<'static> for Silent {
        fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(ID_HMAC_WITH_SHA256)
        }
        fn max_mac_len(&self) -> usize {
            32
        }
        fn do_update(&mut self, _: &[u8]) {}
        fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
            out[32] = self.1;
            Ok(self.0)
        }
    }
    let (mut a, mut b) = ([0; 64], [0; 64]);
    let header = PKIHeader::new(
        Pvno::cmp2021,
        general_name(&mut a, "sender"),
        general_name(&mut b, "recipient"),
    );
    let message = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null));
    // The second has an octet beyond the length it gives; the third gives more than there is.
    for calculator in [Silent(0, 0), Silent(32, 1), Silent(65, 1)] {
        let mut out = [0xA5; 256];
        let refused = message.protect_mac_out(calculator, &mut out);
        assert!(matches!(refused, Err(CMPError::MAC(MACError::GenericError(_)))), "{refused:?}");
        assert_eq!(out, [0; 256]);
    }
    message.protect_mac(Silent(33, 1)).unwrap();
}
