//! Refusals: what each error is answered with, and what a received one is read as
//! (RFC 9483 Sections 3.5 and 3.6).
#![cfg(all(feature = "ecdsa", feature = "mac", feature = "alloc"))]

use super::cmp_common::{Contents, Identity, fail_info, in_der_and_ber, null_dn};

use bouncycastle_core::errors::{KEMError, MACError, RNGError, SignatureError};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Int, Null, SequenceOf, UTF8String};
use bouncycastle_pkix::cmp::lightweight::{
    EnrolmentRequest, RequestRejection, error_body, issued_certificate, rejection, rejection_status,
};
use bouncycastle_pkix::cmp::{
    CMPError, CertRepMessage, CertResponse, ErrorMsgContent, KeyRecRepContent, PKIBody,
    PKIFailureInfo, PKIFreeText, PKIHeader, PKIMessage, PKIMessageBuilder, PKIStatus,
    PKIStatusInfo, PollRep, Pvno, RevDetails, RevRepContent,
};
use bouncycastle_pkix::crmf::{CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};

const ALL_STATUSES: [PKIStatus; 7] = [
    PKIStatus::accepted,
    PKIStatus::grantedWithMods,
    PKIStatus::rejection,
    PKIStatus::waiting,
    PKIStatus::revocationWarning,
    PKIStatus::revocationNotification,
    PKIStatus::keyUpdateWarning,
];

fn encoded(body: PKIBody<'_>) -> Vec<u8> {
    let header = PKIHeader::new(Pvno::cmp2000, null_dn(), null_dn());
    PKIMessageBuilder::new(header, body).encode().unwrap()
}

fn status(status: PKIStatus) -> PKIStatusInfo<'static> {
    PKIStatusInfo { status, status_string: None, fail_info: None }
}

/// Whether `body`, decoded, is a refusal; `Err` is the failure bit.
fn refuses(body: PKIBody<'_>) -> Result<bool, u32> {
    let der = encoded(body);
    let message = PKIMessage::from_der(&der).unwrap();
    match rejection(&message) {
        Ok(None) => Ok(false),
        Ok(Some(info)) => {
            assert_eq!(info.status, PKIStatus::rejection);
            Ok(true)
        }
        error => Err(fail_info(error)),
    }
}

/// Every error has the bit its kind has, whatever is under it; what is this side's own has none.
#[test]
fn the_bit_for_each_error() {
    let bad_check = Some(PKIFailureInfo::badMessageCheck);
    let mac = || MACError::VerificationFailed;
    for error in [
        CMPError::NotProtected,
        CMPError::MAC(mac()),
        // A key that a wrong password or another's ciphertext gives, and a policy: as a wrong MAC.
        CMPError::MAC(MACError::GenericError("a key that is not one")),
        CMPError::PKIX(PKIXError::MAC(mac())),
        CMPError::PKIX(PKIXError::KEM(KEMError::GenericError("no"))),
        CMPError::PKIX(PKIXError::NotAcceptedByPolicy),
        CMPError::PKIX(PKIXError::UnusedBitsInSignature),
        CMPError::Signature(SignatureError::SignatureVerificationFailed),
        CMPError::Decapsulation(PKIXError::AlgorithmMismatch),
        CMPError::Decapsulation(PKIXError::KEM(KEMError::GenericError("no"))),
    ] {
        assert_eq!(error.fail_info(), bad_check, "{error:?}");
    }
    let undecodable = PKIMessage::from_der(&[0x30]).unwrap_err();
    assert_eq!(undecodable.fail_info(), Some(PKIFailureInfo::badDataFormat));
    let mismatch = CMPError::PKIX(PKIXError::AlgorithmMismatch);
    assert_eq!(mismatch.fail_info(), Some(PKIFailureInfo::badAlg));
    let rule = CMPError::Validation { fail_info: PKIFailureInfo::badTime, what: "late" };
    assert_eq!(rule.fail_info(), Some(PKIFailureInfo::badTime));

    let header = PKIHeader::new(Pvno::cmp2000, null_dn(), null_dn());
    let too_small = PKIMessageBuilder::new(header, PKIBody::pkiconf(Null)).encode_out(&mut [0; 8]);
    let mut bits = [0; 8];
    for error in [
        CMPError::RNG(RNGError::ReseedRequired),
        CMPError::PKIX(PKIXError::RNG(RNGError::ReseedRequired)),
        CMPError::PKIX(PKIXError::InvalidForCreation("ours")),
        CMPError::InvalidForCreation("ours"),
        CMPError::Rejected,
        CMPError::Waiting,
        too_small.unwrap_err(),
    ] {
        assert_eq!(error.fail_info(), None, "{error:?}");
        let status = rejection_status(&error, &mut bits).unwrap();
        assert_eq!(status.status, PKIStatus::rejection);
        assert_eq!(status.fail_info.unwrap().bits(), PKIFailureInfo::systemFailure);
    }
    let unnamed = CMPError::Validation { fail_info: 1 << 27, what: "" };
    assert!(matches!(rejection_status(&unnamed, &mut bits), Err(CMPError::InvalidForCreation(_))));
}

/// Of the seven statuses in a response, one is a refusal, three are not, and the others, of which
/// nothing can be told, are an error.
#[test]
fn a_response_with_each_status() {
    for value in ALL_STATUSES {
        let expected = match value {
            PKIStatus::rejection => Ok(true),
            PKIStatus::accepted | PKIStatus::grantedWithMods | PKIStatus::waiting => Ok(false),
            _ => Err(PKIFailureInfo::badDataFormat),
        };
        let responses = [CertResponse::rejected(Int::small(0), status(value))];
        let reply = || CertRepMessage::new(SequenceOf::from_slice(&responses));
        for body in [
            PKIBody::ip(reply()),
            PKIBody::cp(reply()),
            PKIBody::kup(reply()),
            PKIBody::ccp(reply()),
            PKIBody::rp(RevRepContent::new(SequenceOf::from_slice(&[status(value)]))),
            PKIBody::krp(KeyRecRepContent {
                status: status(value),
                new_sig_cert: None,
                ca_certs: None,
                key_pair_hist: None,
            }),
        ] {
            assert_eq!(refuses(body), expected, "{value:?}");
        }
        // An error message is one whatever it says, and never reads as a grant.
        let error = PKIBody::error(ErrorMsgContent::new(status(value)));
        assert_eq!(refuses(error), Ok(value != PKIStatus::waiting), "{value:?}");
    }
}

/// A refusal is never an issued certificate, and a certificate beside one is not looked at.
#[test]
fn a_rejection_with_a_certificate_is_a_rejection() {
    let ca = Identity::ca("CA");
    let der = ca.certificate.clone();
    let certificate = bouncycastle_pkix::x509::Certificate::from_der(&der).unwrap();
    let mut response = CertResponse::accepted(Int::small(0), certificate);
    let message = |response: CertResponse<'_>| {
        encoded(PKIBody::ip(CertRepMessage::new(SequenceOf::from_slice(&[response]))))
    };
    let granted = message(response.clone());
    in_der_and_ber(&granted, |message| {
        assert!(issued_certificate(message, EnrolmentRequest::ir).is_ok());
        assert!(rejection(message).unwrap().is_none());
    });
    response.status.status = PKIStatus::rejection;
    in_der_and_ber(&message(response.clone()), |message| {
        let issued = issued_certificate(message, EnrolmentRequest::ir);
        assert!(matches!(issued, Err(CMPError::Rejected)));
        assert!(rejection(message).unwrap().is_some());
    });
    // Nor is a grant with a reason for a refusal a grant.
    let mut bits = [0; 8];
    response.status.fail_info =
        Some(PKIFailureInfo::from_bits(PKIFailureInfo::badPOP, &mut bits).unwrap());
    for status in [PKIStatus::accepted, PKIStatus::grantedWithMods] {
        response.status.status = status;
        in_der_and_ber(&message(response.clone()), |message| {
            let bad = PKIFailureInfo::badDataFormat;
            assert_eq!(fail_info(issued_certificate(message, EnrolmentRequest::ir)), bad);
            assert_eq!(fail_info(rejection(message)), bad);
        });
    }
}

#[test]
fn a_response_has_one_status() {
    let two = [status(PKIStatus::accepted), status(PKIStatus::rejection)];
    let responses = two.clone().map(|status| CertResponse::rejected(Int::small(0), status));
    for body in [
        PKIBody::rp(RevRepContent::new(SequenceOf::from_slice(&two))),
        PKIBody::cp(CertRepMessage::new(SequenceOf::from_slice(&responses))),
        PKIBody::cp(CertRepMessage::new(SequenceOf::from_slice(&[]))),
    ] {
        assert_eq!(refuses(body), Err(PKIFailureInfo::badDataFormat));
    }
    // What has no status is no refusal.
    let poll = [PollRep { cert_req_id: Int::small(0), check_after: Int::small(1), reason: None }];
    assert_eq!(refuses(PKIBody::pkiconf(Null)), Ok(false));
    assert_eq!(refuses(PKIBody::pollRep(SequenceOf::from_slice(&poll))), Ok(false));
}

/// Each request is refused in its own kind of response, which the other side reads as what it is,
/// with the bit and the text.
#[test]
fn a_request_is_refused_in_its_own_response() {
    let client = Identity::new(&Contents::new("client", "client"), None);
    let certificate = client.certificate();
    let spki = certificate.subject_public_key_info();
    let template = || {
        CertTemplate::new()
            .with_subject(certificate.subject().clone())
            .with_public_key(spki.clone())
    };
    let request = CertReqMsgBuilder::new(Int::small(0), template()).sign(client.signer()).unwrap();
    let requests = [CertReqMsg::from_der(&request).unwrap()];
    let requests = || CertReqMessages::from_slice(&requests);
    let p10 = CertificationRequestBuilder::new(certificate.subject().clone(), spki.clone())
        .sign(client.signer())
        .unwrap();
    let p10 = CertificationRequest::from_der(&p10).unwrap();
    let revocation = [RevDetails::new(template())];

    let text = [UTF8String::new("not by this policy"), UTF8String::new("second")];
    let error = CMPError::Validation { fail_info: PKIFailureInfo::badCertTemplate, what: "no" };
    let mut bits = [0; 8];
    let status = rejection_status(&error, &mut bits)
        .unwrap()
        .with_status_string(PKIFreeText::from_slice(&text));
    assert_eq!(status.text(), Some("not by this policy"));
    assert_eq!(PKIStatusInfo::accepted().text(), None);

    use EnrolmentRequest::{cr, ir, kur, p10cr};
    for (body, answer, enrolment) in [
        (PKIBody::ir(requests()), 1, Some(ir)),
        (PKIBody::cr(requests()), 3, Some(cr)),
        (PKIBody::p10cr(p10), 3, Some(p10cr)),
        (PKIBody::kur(requests()), 8, Some(kur)),
        (PKIBody::rr(SequenceOf::from_slice(&revocation)), 12, None),
        (PKIBody::genm(SequenceOf::from_slice(&[])), 23, None),
        (PKIBody::certConf(SequenceOf::from_slice(&[])), 23, None),
    ] {
        let request = encoded(body);
        in_der_and_ber(&request, |request| {
            let refusal = RequestRejection::new(request, status.clone()).unwrap();
            assert_eq!(refusal.body().kind(), answer);
            in_der_and_ber(&encoded(refusal.body()), |message| {
                if let Some(enrolment) = enrolment {
                    let issued = issued_certificate(message, enrolment);
                    assert!(matches!(issued, Err(CMPError::Rejected)), "{issued:?}");
                }
                let info = rejection(message).unwrap().unwrap();
                assert_eq!(info.status, PKIStatus::rejection);
                assert_eq!(info.text(), Some("not by this policy"));
                assert_eq!(info.fail_info.unwrap().bits(), PKIFailureInfo::badCertTemplate);
            });
            for other in [PKIStatus::accepted, PKIStatus::waiting] {
                let other = self::status(other);
                assert!(matches!(
                    RequestRejection::new(request, other),
                    Err(CMPError::InvalidForCreation(_))
                ));
            }
        });
    }
    let PKIBody::error(content) = error_body(&error, &mut bits).unwrap() else { panic!() };
    assert_eq!(content.pki_status_info.fail_info.unwrap().bits(), PKIFailureInfo::badCertTemplate);
}
