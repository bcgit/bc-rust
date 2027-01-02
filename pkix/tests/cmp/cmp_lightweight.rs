//! The Lightweight CMP Profile's rules (RFC 9483): an enrolment from the first request to
//! the confirmation, and the messages a transaction refuses.
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

use super::tsp_common as common;

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{KeyPairGenerator, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Int, Null, SequenceOf};
use bouncycastle_pkix::cmp::lightweight::{
    self, EnrolmentRequest, IssuedCertificate, NONCE_LEN, Transaction, cert_hash, cert_status,
    error_body, implicit_confirm, issued_certificate, single_request,
};
use bouncycastle_pkix::cmp::{
    CMPError, CertOrEncCert, CertRepMessage, CertResponse, CertifiedKeyPair, ErrorMsgContent,
    PKIBody, PKIFailureInfo, PKIHeader, PKIMessage, PKIMessageBuilder, PKIStatus, PKIStatusInfo,
    PollRep, Pvno,
};
use bouncycastle_pkix::crmf::{CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::operator::mac::{PasswordBasedMACCalculator, PasswordMACVerifierProvider};
use bouncycastle_pkix::operator::{DeterministicKeySigner, KeyVerifierProvider, Password};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{Certificate, GeneralName, NameBuilder};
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

fn cert_req_msg(pk: &Pk, sk: &Sk, id: u8, with_subject: bool) -> Vec<u8> {
    let (mut spki, mut subject, mut sender) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    let subject = NameBuilder::new(&mut subject).with_common_name("example.org").finish().unwrap();
    let template = CertTemplate::new().with_public_key(pk.to_spki(&mut spki).unwrap());
    let id = [id];
    let id = Int::new(&id).unwrap();
    let signer = DeterministicKeySigner::new(sk).unwrap();
    if with_subject {
        CertReqMsgBuilder::new(id, template.with_subject(subject)).sign(signer).unwrap()
    } else {
        let mut out = vec![0u8; 512];
        let len = CertReqMsgBuilder::new(id, template)
            .sign_as_sender_out(general_name(&mut sender, "requester"), signer, &mut out)
            .unwrap();
        out.truncate(len);
        out
    }
}

fn fail_info(result: Result<(), CMPError>) -> u32 {
    fail_info2(result)
}

fn fail_info2<T: core::fmt::Debug>(result: Result<T, CMPError>) -> u32 {
    match result {
        Err(CMPError::Validation { fail_info, .. }) => fail_info,
        other => panic!("{other:?}"),
    }
}

/// An end entity enrols with a CA: ir, ip, certConf, pkiconf, each signed, verified and
/// accepted by the other side's transaction.
#[test]
fn an_enrolment_runs_from_request_to_confirmation() {
    let mut rng = DefaultRNG::default();
    let (ee_pk, ee_sk) = key_pair();
    let (ca_pk, ca_sk) = key_pair();
    let certificate = pem_der(TSA_EC_CERTIFICATE);
    let (mut ee_name, mut ca_name) = ([0u8; 64], [0u8; 64]);
    let ee_name = general_name(&mut ee_name, "example.org");
    let ca_name = general_name(&mut ca_name, "the CA");

    // The end entity: ir.
    let mut ee = Transaction::start(&mut rng).unwrap();
    assert_eq!(ee.transaction_id().len(), NONCE_LEN);
    let request = cert_req_msg(&ee_pk, &ee_sk, 0, true);
    let requests = [CertReqMsg::from_der(&request).unwrap()];
    let header = ee.header(Pvno::cmp2000, ee_name.clone(), ca_name.clone());
    assert!(header.recip_nonce.is_none());
    let ir = PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&requests)))
        .sign(DeterministicKeySigner::new(&ee_sk).unwrap())
        .unwrap();

    // The CA: verifies, accepts, checks the request and its proof, answers with ip.
    let received = PKIMessage::from_der(&ir).unwrap();
    received.verify_signature(&KeyVerifierProvider::new(&ee_pk)).unwrap();
    let mut ca = Transaction::accept_request(&received, &mut rng).unwrap();
    assert_eq!(ca.transaction_id(), ee.transaction_id());
    let request = single_request(&received).unwrap();
    request.verify_pop_signature(&KeyVerifierProvider::new(&ee_pk)).unwrap();
    assert!(!lightweight::has_implicit_confirm(&received).unwrap());
    let issued = Certificate::from_der(&certificate).unwrap();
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
    let body =
        PKIBody::ip(CertRepMessage { ca_pubs: None, response: SequenceOf::from_slice(&responses) });
    let header = ca.header(Pvno::cmp2000, ca_name.clone(), ee_name.clone());
    assert_eq!(header.recip_nonce, received.header().sender_nonce);
    let ip = PKIMessageBuilder::new(header, body)
        .sign(DeterministicKeySigner::new(&ca_sk).unwrap())
        .unwrap();

    // The end entity: verifies, accepts, takes the certificate, confirms it.
    let received = PKIMessage::from_der(&ip).unwrap();
    received.verify_signature(&KeyVerifierProvider::new(&ca_pk)).unwrap();
    ee.accept(&received).unwrap();
    let IssuedCertificate {
        certificate: got,
        private_key,
        cert_req_id,
        with_mods,
        implicit_confirm,
    } = issued_certificate(&received, EnrolmentRequest::ir).unwrap();
    assert_eq!(got.tbs_raw(), issued.tbs_raw());
    assert!(private_key.is_none() && !with_mods && !implicit_confirm);
    ee.renew_nonce(&mut rng).unwrap();
    let hash = cert_hash(&got).unwrap();
    let confirmations = [cert_status(&hash, cert_req_id)];
    let header = ee.header(hash.pvno(), ee_name.clone(), ca_name.clone());
    let cert_conf =
        PKIMessageBuilder::new(header, PKIBody::certConf(SequenceOf::from_slice(&confirmations)))
            .sign(DeterministicKeySigner::new(&ee_sk).unwrap())
            .unwrap();

    // The CA: checks the hash, answers with pkiconf.
    let received = PKIMessage::from_der(&cert_conf).unwrap();
    received.verify_signature(&KeyVerifierProvider::new(&ee_pk)).unwrap();
    ca.accept(&received).unwrap();
    let PKIBody::certConf(confirmed) = received.body() else { panic!("{:?}", received.body()) };
    let confirmed = confirmed.iter().next().unwrap().unwrap();
    assert_eq!(confirmed.confirms(received.header().pvno, &issued), Ok(true));
    ca.renew_nonce(&mut rng).unwrap();
    let header = ca.header(Pvno::cmp2000, ca_name, ee_name);
    let pkiconf = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null))
        .sign(DeterministicKeySigner::new(&ca_sk).unwrap())
        .unwrap();

    let received = PKIMessage::from_der(&pkiconf).unwrap();
    received.verify_signature(&KeyVerifierProvider::new(&ca_pk)).unwrap();
    ee.accept(&received).unwrap();
    assert!(matches!(received.body(), PKIBody::pkiconf(Null)));

    // A message replayed from earlier in the operation no longer answers the last nonce.
    let replayed = PKIMessage::from_der(&ip).unwrap();
    assert_eq!(fail_info(ee.accept(&replayed)), PKIFailureInfo::badRecipientNonce);
}

/// The same exchange's first two messages under a shared secret (RFC 9483 Section 4.1.5),
/// with implicit confirmation asked for and granted.
#[test]
fn an_enrolment_under_a_shared_secret_with_implicit_confirmation() {
    let mut rng = DefaultRNG::default();
    let (ee_pk, ee_sk) = key_pair();
    let secret = Password::from_bytes(b"one-time secret").unwrap();
    let certificate = pem_der(TSA_EC_CERTIFICATE);
    let (mut ee_name, mut ca_name) = ([0u8; 64], [0u8; 64]);
    let ee_name = general_name(&mut ee_name, "reference 17");
    let ca_name = general_name(&mut ca_name, "the CA");
    let info = [implicit_confirm()];
    let mac = |scratch| {
        PasswordBasedMACCalculator::<SHA256>::new(&secret, &[5; 16], 1000, scratch).unwrap()
    };

    let mut ee = Transaction::start(&mut rng).unwrap();
    let request = cert_req_msg(&ee_pk, &ee_sk, 0, true);
    let requests = [CertReqMsg::from_der(&request).unwrap()];
    let header = ee
        .header(Pvno::cmp2000, ee_name.clone(), ca_name.clone())
        .with_sender_kid(b"reference 17")
        .with_general_info(&info);
    let mut scratch = [0u8; 128];
    let ir = PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&requests)))
        .protect_mac(mac(&mut scratch))
        .unwrap();

    let received = PKIMessage::from_der(&ir).unwrap();
    received.verify_mac(&PasswordMACVerifierProvider::new(&secret)).unwrap();
    let ca = Transaction::accept_request(&received, &mut rng).unwrap();
    single_request(&received).unwrap();
    assert!(lightweight::has_implicit_confirm(&received).unwrap());
    let issued = Certificate::from_der(&certificate).unwrap();
    let responses = [CertResponse {
        cert_req_id: Int::new(&[0]).unwrap(),
        status: PKIStatusInfo {
            status: PKIStatus::grantedWithMods,
            status_string: None,
            fail_info: None,
        },
        certified_key_pair: Some(CertifiedKeyPair {
            cert_or_enc_cert: CertOrEncCert::Certificate(issued),
            private_key: None,
            publication_info: None,
        }),
        rsp_info: None,
    }];
    let body =
        PKIBody::ip(CertRepMessage { ca_pubs: None, response: SequenceOf::from_slice(&responses) });
    let header = ca.header(Pvno::cmp2000, ca_name, ee_name).with_general_info(&info);
    let mut scratch = [0u8; 128];
    let ip = PKIMessageBuilder::new(header, body).protect_mac(mac(&mut scratch)).unwrap();

    let received = PKIMessage::from_der(&ip).unwrap();
    received.verify_mac(&PasswordMACVerifierProvider::new(&secret)).unwrap();
    ee.accept(&received).unwrap();
    let issued = issued_certificate(&received, EnrolmentRequest::ir).unwrap();
    assert!(issued.with_mods && issued.implicit_confirm);
}

/// A signed message with `header` and `body`, decoded by `check`.
fn with_message(header: PKIHeader<'_>, body: PKIBody<'_>, check: impl FnOnce(&PKIMessage<'_>)) {
    let (_, sk) = key_pair();
    let der = PKIMessageBuilder::new(header, body)
        .sign(DeterministicKeySigner::new(&sk).unwrap())
        .unwrap();
    check(&PKIMessage::from_der(&der).unwrap());
}

#[test]
fn a_transaction_refuses_what_section_3_5_lists() {
    let mut rng = DefaultRNG::default();
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    let (a, b) = (general_name(&mut a, "a"), general_name(&mut b, "b"));
    let ee = Transaction::start(&mut rng).unwrap();
    let request_header = ee.header(Pvno::cmp2000, a.clone(), b.clone());
    let nonce = request_header.sender_nonce.clone().unwrap();
    let id = ee.transaction_id().to_vec();
    let answer = || {
        PKIHeader::new(Pvno::cmp2000, b.clone(), a.clone())
            .with_transaction_id(&id)
            .with_sender_nonce(&[0x77; 16])
            .with_recip_nonce(nonce.as_bytes())
    };
    let accept = |header: PKIHeader<'_>| {
        let mut result = None;
        with_message(header, PKIBody::pkiconf(Null), |m| result = Some(ee.clone().accept(m)));
        result.unwrap()
    };

    assert_eq!(accept(answer()), Ok(()));
    let mut header = answer();
    header.pvno = Pvno::cmp1999;
    assert_eq!(fail_info(accept(header)), PKIFailureInfo::unsupportedVersion);
    let mut header = answer();
    header.pvno = Pvno::cmp2021;
    assert_eq!(accept(header), Ok(()));
    let mut header = answer();
    header.transaction_id = None;
    assert_eq!(fail_info(accept(header)), PKIFailureInfo::badDataFormat);
    assert_eq!(
        fail_info(accept(answer().with_transaction_id(&[0; 16]))),
        PKIFailureInfo::badRequest
    );
    let mut header = answer();
    header.sender_nonce = None;
    assert_eq!(fail_info(accept(header)), PKIFailureInfo::badSenderNonce);
    assert_eq!(
        fail_info(accept(answer().with_sender_nonce(&[1; 15]))),
        PKIFailureInfo::badSenderNonce
    );
    assert_eq!(
        fail_info(accept(answer().with_sender_nonce(&[1; 65]))),
        PKIFailureInfo::badSenderNonce
    );
    assert_eq!(accept(answer().with_sender_nonce(&[1; 64])), Ok(()));
    let mut header = answer();
    header.recip_nonce = None;
    assert_eq!(fail_info(accept(header)), PKIFailureInfo::badRecipientNonce);
    assert_eq!(
        fail_info(accept(answer().with_recip_nonce(&[0; 16]))),
        PKIFailureInfo::badRecipientNonce
    );

    // Without protection: refused, unless it is an error message.
    let unprotected = |body: PKIBody<'_>| {
        let mut out = [0u8; 512];
        let len = PKIMessageBuilder::new(answer(), body).encode_out(&mut out).unwrap();
        ee.clone().accept(&PKIMessage::from_der(&out[..len]).unwrap())
    };
    assert_eq!(fail_info(unprotected(PKIBody::pkiconf(Null))), PKIFailureInfo::badMessageCheck);
    let mut bits = [0u8; 8];
    let error = error_body(
        &CMPError::Validation { fail_info: PKIFailureInfo::badPOP, what: "the proof" },
        &mut bits,
    )
    .unwrap();
    assert_eq!(unprotected(error.clone()), Ok(()));
    // Protected, the message's nonce is the one the next header returns; without
    // protection the message leaves the transaction as it was.
    let returned = |ee: &Transaction| {
        let header = ee.header(Pvno::cmp2000, a.clone(), b.clone());
        header.recip_nonce.map(|nonce| nonce.as_bytes().to_vec())
    };
    let mut protected = ee.clone();
    with_message(answer(), error.clone(), |m| assert_eq!(protected.accept(m), Ok(())));
    assert_eq!(returned(&protected), Some(vec![0x77; 16]));
    let mut open = ee.clone();
    let mut out = [0u8; 512];
    let len = PKIMessageBuilder::new(answer(), error).encode_out(&mut out).unwrap();
    assert_eq!(open.accept(&PKIMessage::from_der(&out[..len]).unwrap()), Ok(()));
    assert_eq!(returned(&open), None);
    // An error message that delays the response is not one of those (Section 4.4:
    // "protection REQUIRED").
    let info = PKIStatusInfo { status: PKIStatus::waiting, status_string: None, fail_info: None };
    assert_eq!(
        fail_info(unprotected(PKIBody::error(ErrorMsgContent::new(info)))),
        PKIFailureInfo::badMessageCheck
    );

    // The first request: the same header checks, and an identifier that fits.
    let first = |header: PKIHeader<'_>| {
        let mut result = None;
        with_message(header, PKIBody::pkiconf(Null), |m| {
            result = Some(Transaction::accept_request(m, &mut DefaultRNG::default()).map(|_| ()))
        });
        result.unwrap()
    };
    let request =
        || PKIHeader::new(Pvno::cmp2000, a.clone(), b.clone()).with_sender_nonce(&[2; 16]);
    assert_eq!(first(request().with_transaction_id(&[3; 16])), Ok(()));
    // A request is protected: the error message that may go without starts nothing.
    let mut bits = [0u8; 8];
    let error = error_body(
        &CMPError::Validation { fail_info: PKIFailureInfo::badPOP, what: "the proof" },
        &mut bits,
    )
    .unwrap();
    for body in [PKIBody::pkiconf(Null), error] {
        let mut out = [0u8; 512];
        let header = request().with_transaction_id(&[3; 16]);
        let len = PKIMessageBuilder::new(header, body).encode_out(&mut out).unwrap();
        let message = PKIMessage::from_der(&out[..len]).unwrap();
        let started = Transaction::accept_request(&message, &mut DefaultRNG::default());
        assert_eq!(fail_info(started.map(|_| ())), PKIFailureInfo::badMessageCheck);
    }
    assert_eq!(fail_info(first(request())), PKIFailureInfo::badDataFormat);
    assert_eq!(
        fail_info(first(request().with_transaction_id(&[3; 65]))),
        PKIFailureInfo::badDataFormat
    );
    assert_eq!(first(request().with_transaction_id(&[3; 64])), Ok(()));
    let mut header = request().with_transaction_id(&[3; 16]);
    header.sender_nonce = None;
    assert_eq!(fail_info(first(header)), PKIFailureInfo::badSenderNonce);
}

#[test]
fn requests_and_responses_the_profile_does_not_allow() {
    let (pk, sk) = key_pair();
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    let (a, b) = (general_name(&mut a, "a"), general_name(&mut b, "b"));
    let header = || PKIHeader::new(Pvno::cmp2000, a.clone(), b.clone());
    let request_info = |body: PKIBody<'_>| {
        let mut result = None;
        with_message(header(), body, |m| result = Some(single_request(m).map(|_| ())));
        fail_info(result.unwrap())
    };

    let good = cert_req_msg(&pk, &sk, 0, true);
    let other_id = cert_req_msg(&pk, &sk, 1, true);
    let no_subject = cert_req_msg(&pk, &sk, 0, false);
    let one = |der: &[u8], check: &dyn Fn(PKIBody<'_>)| {
        let requests = [CertReqMsg::from_der(der).unwrap()];
        check(PKIBody::cr(CertReqMessages::from_slice(&requests)));
    };
    one(&good, &|body| with_message(header(), body, |m| assert!(single_request(m).is_ok())));
    one(&other_id, &|body| assert_eq!(request_info(body), PKIFailureInfo::badCertTemplate));
    one(&no_subject, &|body| assert_eq!(request_info(body), PKIFailureInfo::badCertTemplate));
    let two = [CertReqMsg::from_der(&good).unwrap(), CertReqMsg::from_der(&good).unwrap()];
    assert_eq!(
        request_info(PKIBody::kur(CertReqMessages::from_slice(&two))),
        PKIFailureInfo::badDataFormat
    );
    // `CertReqMessages` is `SIZE (1..MAX)`: one with none at all is not written, and one
    // received does not decode.
    let mut out = [0u8; 256];
    assert!(matches!(
        PKIMessageBuilder::new(header(), PKIBody::ir(CertReqMessages::from_slice(&[])))
            .encode_out(&mut out),
        Err(CMPError::ASN1(_))
    ));
    let len = PKIMessageBuilder::new(header(), PKIBody::genm(SequenceOf::from_slice(&[])))
        .encode_out(&mut out)
        .unwrap();
    // The same message with the body's tag changed from genm [21] to ir [0].
    let at = out[..len].iter().rposition(|b| *b == 0xB5).unwrap();
    assert_eq!(out[at..len], [0xB5, 0x02, 0x30, 0x00]);
    out[at] = 0xA0;
    assert!(matches!(PKIMessage::from_der(&out[..len]), Err(CMPError::ASN1(_))));
    assert_eq!(request_info(PKIBody::pkiconf(Null)), PKIFailureInfo::badRequest);

    // Responses.
    let certificate = pem_der(TSA_EC_CERTIFICATE);
    let issued = Certificate::from_der(&certificate).unwrap();
    let pair = || {
        Some(CertifiedKeyPair {
            cert_or_enc_cert: CertOrEncCert::Certificate(issued.clone()),
            private_key: None,
            publication_info: None,
        })
    };
    let response = |id: u8, status: PKIStatus, pair| CertResponse {
        cert_req_id: Int::new(if id == 0 { &[0] } else { &[0xFF] }).unwrap(),
        status: PKIStatusInfo { status, status_string: None, fail_info: None },
        certified_key_pair: pair,
        rsp_info: None,
    };
    use EnrolmentRequest::{cr, ir, kur, p10cr};
    let outcome_in = |body: PKIBody<'_>, request| {
        let mut result = None;
        with_message(header(), body, |m| {
            result =
                Some(issued_certificate(m, request).map(|issued| issued.cert_req_id.is_negative()))
        });
        result.unwrap()
    };
    fn rep<'a>(responses: &'a [CertResponse<'a>]) -> CertRepMessage<'a> {
        CertRepMessage { ca_pubs: None, response: SequenceOf::from_slice(responses) }
    }
    let outcome =
        |responses: &[CertResponse<'_>], request| outcome_in(PKIBody::cp(rep(responses)), request);
    let bad_format = |result| assert_eq!(fail_info2(result), PKIFailureInfo::badDataFormat);
    assert_eq!(outcome(&[response(0, PKIStatus::accepted, pair())], cr), Ok(false));
    assert_eq!(outcome(&[response(1, PKIStatus::accepted, pair())], p10cr), Ok(true));
    bad_format(outcome(&[response(1, PKIStatus::accepted, pair())], cr));
    bad_format(outcome(&[response(0, PKIStatus::accepted, pair())], p10cr));
    assert_eq!(outcome(&[response(0, PKIStatus::rejection, None)], cr), Err(CMPError::Rejected));
    assert_eq!(outcome(&[response(0, PKIStatus::waiting, None)], cr), Err(CMPError::Waiting));
    bad_format(outcome(&[response(0, PKIStatus::accepted, None)], cr));
    bad_format(outcome(&[response(0, PKIStatus::keyUpdateWarning, pair())], cr));
    bad_format(outcome(&[], cr));
    let two = [response(0, PKIStatus::accepted, pair()), response(0, PKIStatus::accepted, pair())];
    bad_format(outcome(&two, cr));
    // A failInfo beside a positive status.
    let mut bits = [0u8; 8];
    let mut with_fail_info = response(0, PKIStatus::accepted, pair());
    with_fail_info.status.fail_info =
        Some(PKIFailureInfo::from_bits(PKIFailureInfo::badTime, &mut bits).unwrap());
    bad_format(outcome(&[with_fail_info], cr));

    // Each request has its one response body.
    let good = [response(0, PKIStatus::accepted, pair())];
    for (request, answers) in
        [(ir, [true, false, false]), (cr, [false, true, false]), (kur, [false, false, true])]
    {
        let bodies = [PKIBody::ip(rep(&good)), PKIBody::cp(rep(&good)), PKIBody::kup(rep(&good))];
        for (body, answers) in bodies.into_iter().zip(answers) {
            match outcome_in(body, request) {
                Ok(false) => assert!(answers),
                other => {
                    assert!(!answers);
                    assert_eq!(fail_info2(other), PKIFailureInfo::badRequest);
                }
            }
        }
    }
    let minus_one = [response(1, PKIStatus::accepted, pair())];
    assert_eq!(
        fail_info2(outcome_in(PKIBody::ip(rep(&minus_one)), p10cr)),
        PKIFailureInfo::badRequest
    );

    // An error message is a rejection, or a delay if its status is waiting.
    let error = |status| {
        let info = PKIStatusInfo { status, status_string: None, fail_info: None };
        outcome_in(PKIBody::error(ErrorMsgContent::new(info)), ir)
    };
    assert_eq!(error(PKIStatus::rejection), Err(CMPError::Rejected));
    assert_eq!(error(PKIStatus::waiting), Err(CMPError::Waiting));
    assert_eq!(fail_info2(outcome_in(PKIBody::pkiconf(Null), ir)), PKIFailureInfo::badRequest);

    // The confirmation repeats the response's certReqId.
    let minus_one = Int::new(&[0xFF]).unwrap();
    let hash = cert_hash(&issued).unwrap();
    assert_eq!(cert_status(&hash, minus_one.clone()).cert_req_id, minus_one);
}

/// A response is delayed and polled for (RFC 9483 Section 4.4): the final response answers
/// the request's nonce, not the last poll's.
#[test]
fn a_delayed_response_answers_the_request_nonce() {
    let mut rng = DefaultRNG::default();
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    let (a, b) = (general_name(&mut a, "a"), general_name(&mut b, "b"));
    let mut ee = Transaction::start(&mut rng).unwrap();
    let id = ee.transaction_id().to_vec();
    let nonce_of = |ee: &Transaction| {
        ee.header(Pvno::cmp2000, a.clone(), b.clone()).sender_nonce.unwrap().as_bytes().to_vec()
    };
    let answer = |recip: &[u8], body: PKIBody<'_>, ee: &mut Transaction| {
        let header = PKIHeader::new(Pvno::cmp2000, b.clone(), a.clone())
            .with_transaction_id(&id)
            .with_sender_nonce(&[0x55; 16])
            .with_recip_nonce(recip);
        let mut result = None;
        with_message(header, body, |m| result = Some(ee.accept(m)));
        result.unwrap()
    };
    let waiting = || {
        let info =
            PKIStatusInfo { status: PKIStatus::waiting, status_string: None, fail_info: None };
        PKIBody::error(ErrorMsgContent::new(info))
    };
    let request_nonce = nonce_of(&ee);
    assert_eq!(answer(&request_nonce, waiting(), &mut ee), Ok(()));

    // Two polls, each under a fresh nonce; a refused message in between changes nothing.
    ee.renew_nonce_for_poll(&mut rng).unwrap();
    let first_poll = nonce_of(&ee);
    assert_ne!(first_poll, request_nonce);
    assert_eq!(fail_info(answer(&[0; 16], waiting(), &mut ee)), PKIFailureInfo::badRecipientNonce);
    assert_eq!(nonce_of(&ee), first_poll);
    assert_eq!(answer(&first_poll, waiting(), &mut ee), Ok(()));
    ee.renew_nonce_for_poll(&mut rng).unwrap();
    let second_poll = nonce_of(&ee);
    // The request's nonce is for the final response: the first response again, a pollRep
    // and a certificate response that waits are each refused under it, and leave it kept.
    let poll_reps =
        [PollRep { cert_req_id: Int::small(0), check_after: Int::small(1), reason: None }];
    let waits = [CertResponse {
        cert_req_id: Int::small(0),
        status: PKIStatusInfo { status: PKIStatus::waiting, status_string: None, fail_info: None },
        certified_key_pair: None,
        rsp_info: None,
    }];
    // One response of two that waits.
    let granted =
        PKIStatusInfo { status: PKIStatus::accepted, status_string: None, fail_info: None };
    let mixed = [
        CertResponse {
            cert_req_id: Int::small(1),
            status: granted,
            certified_key_pair: None,
            rsp_info: None,
        },
        waits[0].clone(),
    ];
    let delaying = [
        waiting(),
        PKIBody::pollRep(SequenceOf::from_slice(&poll_reps)),
        PKIBody::ip(CertRepMessage { ca_pubs: None, response: SequenceOf::from_slice(&waits) }),
        PKIBody::cp(CertRepMessage { ca_pubs: None, response: SequenceOf::from_slice(&mixed) }),
    ];
    for body in delaying {
        assert_eq!(
            fail_info(answer(&request_nonce, body.clone(), &mut ee)),
            PKIFailureInfo::badRecipientNonce
        );
        assert_eq!(answer(&second_poll, body, &mut ee.clone()), Ok(()));
    }
    assert_eq!(
        fail_info(answer(&first_poll, waiting(), &mut ee)),
        PKIFailureInfo::badRecipientNonce
    );

    // The final response, to the request's nonce; once taken, that nonce is spent.
    assert_eq!(answer(&request_nonce, PKIBody::pkiconf(Null), &mut ee), Ok(()));
    assert_eq!(
        fail_info(answer(&request_nonce, PKIBody::pkiconf(Null), &mut ee)),
        PKIFailureInfo::badRecipientNonce
    );
    assert_eq!(answer(&second_poll, PKIBody::pkiconf(Null), &mut ee), Ok(()));

    // A final response under the last poll's nonce spends the request's nonce as well, so
    // a later delay in the operation keeps the nonce of the request it delays.
    let mut other = Transaction::start(&mut rng).unwrap();
    let other_id = other.transaction_id().to_vec();
    let answer_other = |recip: &[u8], body: PKIBody<'_>, ee: &mut Transaction| {
        let header = PKIHeader::new(Pvno::cmp2000, b.clone(), a.clone())
            .with_transaction_id(&other_id)
            .with_sender_nonce(&[0x55; 16])
            .with_recip_nonce(recip);
        let mut result = None;
        with_message(header, body, |m| result = Some(ee.accept(m)));
        result.unwrap()
    };
    let request = nonce_of(&other);
    assert_eq!(answer_other(&request, waiting(), &mut other), Ok(()));
    other.renew_nonce_for_poll(&mut rng).unwrap();
    let poll = nonce_of(&other);
    assert_eq!(answer_other(&poll, PKIBody::pkiconf(Null), &mut other), Ok(()));
    assert_eq!(
        fail_info(answer_other(&request, PKIBody::pkiconf(Null), &mut other)),
        PKIFailureInfo::badRecipientNonce
    );
    other.renew_nonce(&mut rng).unwrap();
    let confirmation = nonce_of(&other);
    assert_eq!(answer_other(&confirmation, waiting(), &mut other), Ok(()));
    other.renew_nonce_for_poll(&mut rng).unwrap();
    assert_eq!(answer_other(&confirmation, PKIBody::pkiconf(Null), &mut other), Ok(()));

    // Without a poll, a renewed nonce forgets the old one.
    ee.renew_nonce(&mut rng).unwrap();
    assert_eq!(
        fail_info(answer(&second_poll, PKIBody::pkiconf(Null), &mut ee)),
        PKIFailureInfo::badRecipientNonce
    );
}

/// `implicitConfirm` with a value that is not NULL is refused.
#[test]
fn implicit_confirm_is_null() {
    use bouncycastle_pkix::cmp::{InfoTypeAndValue, oid};
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    let (a, b) = (general_name(&mut a, "a"), general_name(&mut b, "b"));
    let has = |info: &[InfoTypeAndValue<'_>]| {
        let header = PKIHeader::new(Pvno::cmp2000, a.clone(), b.clone()).with_general_info(info);
        let mut result = None;
        with_message(header, PKIBody::pkiconf(Null), |m| {
            result = Some(lightweight::has_implicit_confirm(m))
        });
        result.unwrap()
    };
    assert_eq!(has(&[implicit_confirm()]), Ok(true));
    assert_eq!(has(&[InfoTypeAndValue::new(oid::ID_IT_CA_CERTS)]), Ok(false));
    assert_eq!(
        fail_info2(has(&[InfoTypeAndValue::new(oid::ID_IT_IMPLICIT_CONFIRM)])),
        PKIFailureInfo::badDataFormat
    );
    let mut scratch = [0u8; 8];
    let not_null =
        InfoTypeAndValue::with_value(oid::ID_IT_IMPLICIT_CONFIRM, &true, &mut scratch).unwrap();
    assert_eq!(fail_info2(has(&[not_null])), PKIFailureInfo::badDataFormat);
    // The tag of a NULL, with an octet in it.
    let full = bouncycastle_pkix::asn1::Any::from_der(&[5, 1, 0]).unwrap();
    let not_null =
        InfoTypeAndValue { info_type: oid::ID_IT_IMPLICIT_CONFIRM, info_value: Some(full) };
    assert_eq!(fail_info2(has(&[not_null])), PKIFailureInfo::badDataFormat);
}

/// In BER it is a NULL with its length in the long form.
#[test]
fn implicit_confirm_in_ber() {
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    let info = [implicit_confirm()];
    let header =
        PKIHeader::new(Pvno::cmp2000, general_name(&mut a, "a"), general_name(&mut b, "b"));
    let der = PKIMessageBuilder::new(header.with_general_info(&info), PKIBody::pkiconf(Null))
        .encode()
        .unwrap();
    super::cmp_common::in_der_and_ber(&der, |message| {
        assert_eq!(lightweight::has_implicit_confirm(message), Ok(true));
    });
}

#[test]
fn an_error_body_carries_the_failure_bit() {
    let bits_of = |error: &CMPError| {
        let mut scratch = [0u8; 8];
        let PKIBody::error(content) = error_body(error, &mut scratch).unwrap() else {
            unreachable!()
        };
        assert_eq!(content.pki_status_info.status, PKIStatus::rejection);
        content.pki_status_info.fail_info.unwrap().bits()
    };
    let validation = CMPError::Validation { fail_info: PKIFailureInfo::badSenderNonce, what: "" };
    assert_eq!(bits_of(&validation), PKIFailureInfo::badSenderNonce);
    assert_eq!(bits_of(&CMPError::NotProtected), PKIFailureInfo::badMessageCheck);
    let mismatch = CMPError::PKIX(bouncycastle_pkix::PKIXError::AlgorithmMismatch);
    assert_eq!(bits_of(&mismatch), PKIFailureInfo::badAlg);
    let policy = CMPError::PKIX(bouncycastle_pkix::PKIXError::NotAcceptedByPolicy);
    assert_eq!(bits_of(&policy), PKIFailureInfo::badMessageCheck);
    // A signature that does not verify is protection that did not, as a MAC's is.
    let failed = bouncycastle_core::errors::SignatureError::SignatureVerificationFailed;
    assert_eq!(bits_of(&CMPError::Signature(failed)), PKIFailureInfo::badMessageCheck);
    let failed = bouncycastle_core::errors::MACError::VerificationFailed;
    assert_eq!(bits_of(&CMPError::MAC(failed)), PKIFailureInfo::badMessageCheck);
    assert_eq!(bits_of(&CMPError::Rejected), PKIFailureInfo::systemFailure);
    // A bit the syntax does not name cannot be sent.
    let mut scratch = [0u8; 8];
    let unnamed = CMPError::Validation { fail_info: 1 << 27, what: "" };
    assert!(matches!(error_body(&unnamed, &mut scratch), Err(CMPError::InvalidForCreation(_))));
    assert_eq!(bits_of(&CMPError::Rejected), PKIFailureInfo::systemFailure);
    let asn1 = PKIMessage::from_der(&[0x30]).unwrap_err();
    assert_eq!(bits_of(&asn1), PKIFailureInfo::badDataFormat);
}

/// An RNG that reports fewer octets than it was asked for, from its second draw or its first.
struct Short {
    whole_draws: usize,
}

impl RNG for Short {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(RNGError::ReseedRequired)
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        out.fill(0xEE);
        let whole = self.whole_draws > 0;
        self.whole_draws = self.whole_draws.saturating_sub(1);
        Ok(if whole { out.len() } else { out.len() - 1 })
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(RNGError::ReseedRequired)
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// No identifier and no nonce is made of fewer octets than it has.
#[test]
fn a_short_draw_starts_no_transaction() {
    for whole_draws in [0, 1] {
        let started = Transaction::start(&mut Short { whole_draws });
        assert!(matches!(started, Err(CMPError::RNG(_))), "{whole_draws}");
    }
    assert!(Transaction::start(&mut Short { whole_draws: 2 }).is_ok());
}
