//! CMC's PKI Requests and Responses in signed-data: each round trip, and each rule of RFC
//! 10002 Sections 3.2, 4 and 5 refused with its own error when it is broken.
#![cfg(all(feature = "ecdsa", feature = "alloc"))]

use super::cmc_cms_common;

use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{JoinHandle, spawn};

use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, ErrorKind, Int, OID, OctetString, SequenceOf, oid as new_oid,
};
use bouncycastle_pkix::cmc::{
    BodyPartID, BodyPartPath, CMCError, CMCUnsignedData, CertificateSignedRequest,
    CertificateSignedResponse, MAX_SIGNERS, PKIData, PKIDataBuilder, RevokeRequest,
    SelfSignedRequest, SenderNonce, SimplePKIResponse, TaggedRequest, TransactionId,
    UnsignedRevocationRequest, oid, sign_pki_data, sign_pki_data_vec_backed, sign_pki_response,
    sign_pki_response_vec_backed, sign_with_requested_key, sign_with_requested_key_vec_backed,
    unauthenticated_pki_data, unvalidated_signer_certificates, unvalidated_sole_signer_certificate,
};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, EncodedAttribute, SignedDataBuilder, SignerAttributes, SignerIdentifier,
};
use bouncycastle_pkix::operator::oid::ID_SHA256;
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, ContentSigner, MAX_DIGEST_LEN};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, CRLBuilder, CRLReason, Certificate, CertificateList, Name, Time,
};

use cmc_cms_common::{
    Key, by_key, by_name, der, in_segments, pki_data, pki_response, pki_response_to, signed_data,
};

/// `content` as `content_type` signed by each of `signers` for its certificate.
fn signed(
    content: &[u8],
    content_type: OID<'static>,
    signers: &[(&Key, SignerIdentifier<'_>)],
    certificates: &[Certificate<'_>],
) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(content, &mut scratch)
        .with_content_type(content_type)
        .with_certificates(certificates);
    for (key, sid) in signers {
        builder.add_signer(sid, key.signer()).unwrap();
    }
    builder.finish().unwrap()
}

fn verify_request(message: &[u8], certificates: &[Certificate<'_>]) -> Result<Vec<u8>, CMCError> {
    let mut scratch = Vec::new();
    let message = signed_data(message, &mut scratch);
    let verified = CertificateSignedRequest::verify(
        &message,
        certificates,
        AnyKeyVerifierProvider::from_spki,
    )?;
    verified.pki_data()?;
    Ok(verified.content().to_vec())
}

fn verify_response(message: &[u8], certificates: &[Certificate<'_>]) -> Result<Vec<u8>, CMCError> {
    let mut scratch = Vec::new();
    let message = signed_data(message, &mut scratch);
    let verified = CertificateSignedResponse::verify(
        &message,
        certificates,
        AnyKeyVerifierProvider::from_spki,
    )?;
    verified.pki_response()?;
    Ok(verified.content().to_vec())
}

/// A PKI Request or a PKI Response, which are verified by the same rules.
struct Kind {
    content_type: OID<'static>,
    content: Vec<u8>,
    /// Another of the same length.
    other: Vec<u8>,
    verify: fn(&[u8], &[Certificate<'_>]) -> Result<Vec<u8>, CMCError>,
}

impl Kind {
    fn both() -> [Kind; 2] {
        let request = |octet: u8| {
            let mut scratch = Vec::new();
            let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
            builder.add_control(&SenderNonce(OctetString::new(&[octet; 16]))).unwrap();
            builder.finish().unwrap().to_vec()
        };
        [
            Kind {
                content_type: oid::ID_CCT_PKI_DATA,
                content: request(0x11),
                other: request(0x22),
                verify: verify_request,
            },
            Kind {
                content_type: oid::ID_CCT_PKI_RESPONSE,
                content: pki_response(),
                other: pki_response_to(8),
                verify: verify_response,
            },
        ]
    }

    fn signed(&self, signers: &[(&Key, SignerIdentifier<'_>)]) -> Vec<u8> {
        signed(&self.content, self.content_type.clone(), signers, &[])
    }
}

/// The number of the request whose key signed.
fn verify_self_signed(message: &[u8]) -> Result<BodyPartID, CMCError> {
    let mut scratch = Vec::new();
    let message = signed_data(message, &mut scratch);
    let verified = SelfSignedRequest::verify(&message, AnyKeyVerifierProvider::from_spki)?;
    assert_eq!(Some(verified.content_of_unidentified_sender()), message.content());
    verified.pki_data_of_unidentified_sender()?;
    verified.signing_request().body_part_id()
}

fn signature_refused<T: core::fmt::Debug>(result: Result<T, CMCError>) {
    assert!(matches!(result, Err(CMCError::CMS(CMSError::Signature(_)))), "{result:?}");
}

/// A message signed for one certificate and for two, named each way, in DER and in BER; an
/// RA's and a client's certificate are each verified with their own key.
#[test]
fn a_message_signed_for_certificates() {
    Kind::both().iter().for_each(signed_for_certificates);
}

fn signed_for_certificates(kind: &Kind) {
    let (content, verify) = (&kind.content, kind.verify);
    let (client, ra) = (Key::new(), Key::new());
    let (client_der, ra_der) = (client.certificate("client", 1), ra.certificate("RA", 2));
    let client_cert = Certificate::from_der(&client_der).unwrap();
    let ra_cert = Certificate::from_der(&ra_der).unwrap();

    for sid in [by_name(&client_cert), by_key(&client_cert)] {
        let message = kind.signed(&[(&client, sid)]);
        let one = [client_cert.clone()];
        assert_eq!(verify(&message, &one), Ok(content.clone()));
        let ber = in_segments(&message, content);
        assert!(ber.len() > message.len() && ber[1] == 0x80);
        assert_eq!(verify(&ber, &one), Ok(content.clone()));
        // Another certificate, too few and too many.
        let other = verify(&message, core::slice::from_ref(&ra_cert));
        assert_eq!(other, Err(CMCError::SignerCertificateMismatch));
        assert_eq!(verify(&message, &[]), Err(CMCError::SignerCount));
        let two = [client_cert.clone(), ra_cert.clone()];
        assert_eq!(verify(&message, &two), Err(CMCError::SignerCount));
    }

    let both = [(&client, by_name(&client_cert)), (&ra, by_key(&ra_cert))];
    let message = kind.signed(&both);
    // In either order, and only both.
    let (two, reversed) =
        ([client_cert.clone(), ra_cert.clone()], [ra_cert.clone(), client_cert.clone()]);
    for certificates in [&two, &reversed] {
        assert_eq!(verify(&message, certificates), Ok(content.clone()));
        assert_eq!(verify(&message, &certificates[..1]), Err(CMCError::SignerCount));
    }
    let mismatch = || Err(CMCError::SignerCertificateMismatch);
    let twice = [client_cert.clone(), client_cert.clone()];
    assert_eq!(verify(&message, &twice), mismatch());
    // One that signed twice does not stand for the other.
    let signers = [(&client, by_name(&client_cert)), (&client, by_key(&client_cert))];
    let message = kind.signed(&signers);
    assert_eq!(verify(&message, &twice), Ok(content.clone()));
    assert_eq!(verify(&message, &two), mismatch());
    assert_eq!(verify(&message, &reversed), mismatch());

    // One good signature does not stand for the other.
    let wrong = Key::new();
    for bad in [
        [(&wrong, by_name(&client_cert)), (&ra, by_key(&ra_cert))],
        [(&client, by_name(&client_cert)), (&wrong, by_key(&ra_cert))],
    ] {
        let message = kind.signed(&bad);
        signature_refused(verify(&message, &two));
    }

    // Two certificates with one key identifier and two keys: it does not say which signed.
    let shadow = ra.certificate_named("shadow", 3, &client.identifier());
    let shadowed = [client_cert.clone(), Certificate::from_der(&shadow).unwrap()];
    let signers = [(&client, by_key(&client_cert)), (&client, by_key(&client_cert))];
    let message = kind.signed(&signers);
    assert_eq!(verify(&message, &shadowed), mismatch());
}

/// A certificate for another key under the same name and serial number does not verify.
#[test]
fn the_key_is_the_certificates() {
    Kind::both().iter().for_each(signed_by_another_key);
}

fn signed_by_another_key(kind: &Kind) {
    let (client, other) = (Key::new(), Key::new());
    let other_der = other.certificate("client", 1);
    let other_cert = Certificate::from_der(&other_der).unwrap();
    let signers = [(&client, by_name(&other_cert))];
    let message = kind.signed(&signers);
    signature_refused((kind.verify)(&message, &[other_cert]));
}

/// The content of one message in another, a changed signature, content held elsewhere, and content
/// of the other kind.
#[test]
fn what_no_certificate_signed_is_refused() {
    let client = Key::new();
    let certificate = client.certificate("client", 1);
    let certificates = [Certificate::from_der(&certificate).unwrap()];
    let kinds = Kind::both();
    for (kind, other_kind) in [(&kinds[0], &kinds[1]), (&kinds[1], &kinds[0])] {
        for sid in [by_name(&certificates[0]), by_key(&certificates[0])] {
            let message = kind.signed(&[(&client, sid.clone())]);
            assert_eq!((kind.verify)(&message, &certificates), Ok(kind.content.clone()));
            assert_eq!((other_kind.verify)(&message, &certificates), Err(CMCError::ContentType));

            let at = message.windows(kind.content.len()).position(|w| w == kind.content).unwrap();
            let mut swapped = message.clone();
            swapped[at..at + kind.other.len()].copy_from_slice(&kind.other);
            let mismatch = CMCError::CMS(CMSError::MessageDigestMismatch);
            assert_eq!((kind.verify)(&swapped, &certificates), Err(mismatch));

            // The last octet is the signature's.
            let mut changed = message.clone();
            *changed.last_mut().unwrap() ^= 1;
            signature_refused((kind.verify)(&changed, &certificates));

            let mut scratch = Vec::new();
            let mut builder = SignedDataBuilder::new_vec_backed(&kind.content, &mut scratch)
                .with_content_type(kind.content_type.clone())
                .detached();
            builder.add_signer(&sid, client.signer()).unwrap();
            let detached = builder.finish().unwrap();
            let absent = CMCError::CMS(CMSError::NoEncapsulatedContent);
            assert_eq!((kind.verify)(&detached, &certificates), Err(absent));
        }
    }
}

/// The certificates of the signers, each named either way and by one that signed twice, are those
/// that verification takes, whatever else is in the message and in whatever order.
#[test]
fn the_signers_certificates_are_collected() {
    let (client, ra, other) = (Key::new(), Key::new(), Key::new());
    let ders = [other.certificate("other", 3), ra.certificate("RA", 2), client.certificate("c", 1)];
    let all = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let [_, of_ra, of_client] = &all;
    for kind in Kind::both() {
        let signers =
            [(&client, by_name(of_client)), (&ra, by_key(of_ra)), (&client, by_key(of_client))];
        let message = signed(&kind.content, kind.content_type.clone(), &signers, &all);
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        let found: Vec<_> =
            unvalidated_signer_certificates(&data).unwrap().collect::<Result<_, _>>().unwrap();
        for (signer, certificate) in data.signers().zip(&found) {
            let sid = signer.unwrap().sid;
            assert!(sid == by_name(certificate) || sid == by_key(certificate));
        }
        let of = |wanted| found.iter().filter(|found| *found == wanted).count();
        assert_eq!((found.len(), of(of_client), of(of_ra)), (3, 2, 1));
        assert_eq!((kind.verify)(&message, &found), Ok(kind.content.clone()));
        assert_eq!(unvalidated_sole_signer_certificate(&data), Err(CMCError::SignerCount));

        // One signer's certificate is not there, and the other's still is.
        let message = signed(&kind.content, kind.content_type.clone(), &signers[..2], &all[..2]);
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        let found: Vec<_> = unvalidated_signer_certificates(&data).unwrap().collect();
        assert_eq!(found.len(), 2);
        assert!(found.contains(&Err(CMCError::NoSignerCertificate)));
        assert!(found.contains(&Ok(of_ra.clone())));
    }
}

/// The one signer's certificate, which may be anywhere in the message or not in it, and not that
/// of the first of two.
#[test]
fn the_sole_signers_certificate() {
    let (client, other) = (Key::new(), Key::new());
    let ders = [other.certificate("other", 3), client.certificate("c", 1)];
    let all = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let sole = |signers: &[_], certificates: &[_]| {
        let message = signed(&pki_response(), oid::ID_CCT_PKI_RESPONSE, signers, certificates);
        let mut scratch = Vec::new();
        unvalidated_sole_signer_certificate(&signed_data(&message, &mut scratch))
            .map(|certificate| certificate.encode().unwrap())
    };
    for sid in [by_name(&all[1]), by_key(&all[1])] {
        let signers = [(&client, sid), (&other, by_name(&all[0]))];
        assert_eq!(sole(&signers[..1], &all), Ok(ders[1].clone()));
        assert_eq!(sole(&signers[..1], &all[..1]), Err(CMCError::NoSignerCertificate));
        assert_eq!(sole(&signers, &all), Err(CMCError::SignerCount));
    }
}

/// As many as are verified are collected and no more, and none of a message without a signer.
#[test]
fn the_certificates_collected_are_bounded() {
    let client = Key::new();
    let certificate = client.certificate("client", 1);
    let certificates = [Certificate::from_der(&certificate).unwrap()];
    let content = pki_response();
    for (count, expected) in [
        (0, Err(CMCError::SignerCount)),
        (1, Ok(1)),
        (16, Ok(16)),
        (17, Err(CMCError::TooManySigners)),
    ] {
        let mut scratch = vec![0u8; 16384];
        let mut builder = SignedDataBuilder::<17>::new_bounded(&content, &mut scratch)
            .with_content_type(oid::ID_CCT_PKI_RESPONSE)
            .with_certificates(&certificates);
        for _ in 0..count {
            builder.add_signer(&by_name(&certificates[0]), client.signer()).unwrap();
        }
        let message = builder.finish().unwrap();
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        assert_eq!(unvalidated_signer_certificates(&data).map(Iterator::count), expected);
        let sole =
            if count == 1 { Ok(certificates[0].clone()) } else { Err(CMCError::SignerCount) };
        assert_eq!(unvalidated_sole_signer_certificate(&data), sole);
    }
}

/// RFC 10002 Section 6.11's "SignedData with no signatures": taken only without a signer, and as a
/// revocation request only.
#[test]
fn an_unsigned_revocation_request() {
    let client = Key::new();
    let certificate = client.certificate("client", 1);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let pkcs10 = client.pkcs10(None);
    let pkcs10 = bouncycastle_pkix::pkcs::CertificationRequest::from_der(&pkcs10).unwrap();
    let request = |revocations: usize, certification: bool| {
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        builder.add_control(&SenderNonce(OctetString::new(&[1; 16]))).unwrap();
        for _ in 0..revocations {
            let name = Name(SequenceOf::from_slice(&[]));
            let revoke = RevokeRequest::new(name, Int::small(7), CRLReason::KeyCompromise)
                .with_shared_secret(b"registered");
            builder.add_control(&revoke).unwrap();
        }
        builder.add_control(&TransactionId(Int::small(1))).unwrap();
        if certification {
            builder.add_certification_request(&pkcs10).unwrap();
        }
        builder.finish().unwrap().to_vec()
    };
    let take = |message: &[u8]| {
        let mut scratch = Vec::new();
        let taken =
            UnsignedRevocationRequest::from_signed_data(&signed_data(message, &mut scratch))?;
        let pki_data = taken.pki_data_of_unidentified_sender()?;
        let mut matched = 0;
        for revoke in pki_data.controls::<RevokeRequest<'_>>()? {
            let (_, revoke) = revoke;
            assert!(!revoke.shared_secret_matches(b"registere"));
            matched += usize::from(revoke.shared_secret_matches(b"registered"));
        }
        Ok((taken.content_of_unidentified_sender().to_vec(), matched))
    };
    for count in [1, 2] {
        let content = request(count, false);
        let message = signed(&content, oid::ID_CCT_PKI_DATA, &[], &[]);
        assert_eq!(take(&in_segments(&message, &content)), Ok((content.clone(), count)));
        assert_eq!(take(&message), Ok((content, count)));
    }
    let content = request(1, false);
    let signed_one =
        signed(&content, oid::ID_CCT_PKI_DATA, &[(&client, by_name(&certificate))], &[]);
    assert_eq!(take(&signed_one), Err(CMCError::SignerCount));
    assert_eq!(
        take(&signed(&content, oid::ID_CCT_PKI_RESPONSE, &[], &[])),
        Err(CMCError::ContentType)
    );
    for content in [request(0, false), request(0, true), request(1, true)] {
        assert_eq!(
            take(&signed(&content, oid::ID_CCT_PKI_DATA, &[], &[])),
            Err(CMCError::NotRevocationRequest)
        );
    }
    let detached = SignedDataBuilder::new(&content, &mut [])
        .with_content_type(oid::ID_CCT_PKI_DATA)
        .detached()
        .finish()
        .unwrap();
    assert_eq!(take(&detached), Err(CMCError::CMS(CMSError::NoEncapsulatedContent)));

    let message = signed(&content, oid::ID_CCT_PKI_DATA, &[], &[]);
    let mut scratch = Vec::new();
    let taken = UnsignedRevocationRequest::from_signed_data(&signed_data(&message, &mut scratch));
    let shown = format!("UnsignedRevocationRequest(<{} octets>)", content.len());
    assert_eq!(format!("{:?}", taken.unwrap()), shown);
}

/// An unsigned revocation request with a message nested in it is refused, as is one with a control
/// that does not decode, before or after the revocation.
#[test]
fn an_unsigned_revocation_request_is_read_whole() {
    let name = || Name(SequenceOf::from_slice(&[]));
    let revoke = RevokeRequest::new(name(), Int::small(7), CRLReason::Superseded);
    let take = |content: &[u8]| {
        let message = signed(content, oid::ID_CCT_PKI_DATA, &[], &[]);
        let mut scratch = Vec::new();
        UnsignedRevocationRequest::from_signed_data(&signed_data(&message, &mut scratch))
            .map(|taken| taken.content_of_unidentified_sender().len())
    };
    let inner = signed(&pki_data(&[], &[]), oid::ID_CCT_PKI_DATA, &[], &[]);
    let mut inner_scratch = Vec::new();
    let inner = ContentInfo::from_ber_vec_backed(&inner, &mut inner_scratch).unwrap();
    for nested in [false, true] {
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        builder.add_control(&revoke).unwrap();
        if nested {
            builder.add_content_info(&inner).unwrap();
        }
        let content = builder.finish().unwrap();
        let expected = if nested { Err(CMCError::NotRevocationRequest) } else { Ok(content.len()) };
        assert_eq!(take(content), expected);
    }
    for first in [false, true] {
        let mut scratch = Vec::new();
        let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
        let other = new_oid!("1.2.3");
        if first {
            builder.add_other_control(&other, &Int::small(1)).unwrap();
        }
        builder.add_control(&revoke).unwrap();
        if !first {
            builder.add_other_control(&other, &Int::small(1)).unwrap();
        }
        let mut content = builder.finish().unwrap().to_vec();
        assert!(take(&content).is_ok());
        // The other control's identifier becomes an OCTET STRING.
        let at = content.windows(4).position(|w| w == [0x06, 2, 0x2A, 3]).unwrap();
        content[at] = 0x04;
        assert!(matches!(take(&content), Err(CMCError::ASN1(_))), "{first}");
    }
}

/// An unsigned revocation request that repeats a number is taken, for its answer, and its parts
/// are not given out as a request's.
#[test]
fn an_unsigned_revocation_request_with_a_repeated_number() {
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    let name = Name(SequenceOf::from_slice(&[]));
    builder.add_control(&RevokeRequest::new(name, Int::small(7), CRLReason::Superseded)).unwrap();
    builder.add_control(&SenderNonce(OctetString::new(&[1]))).unwrap();
    let mut content = builder.finish().unwrap().to_vec();
    // The second control is the last: SEQUENCE { INTEGER 2, .. }.
    let at = content.windows(3).rposition(|w| w == [0x02, 0x01, 0x02]).unwrap();
    content[at + 2] = 1;
    let message = signed(&content, oid::ID_CCT_PKI_DATA, &[], &[]);
    let mut scratch = Vec::new();
    let taken =
        UnsignedRevocationRequest::from_signed_data(&signed_data(&message, &mut scratch)).unwrap();
    assert_eq!(taken.content_of_unidentified_sender(), content);
    assert_eq!(
        taken.pki_data_of_unidentified_sender().map(|_| ()),
        Err(CMCError::RepeatedBodyPartID(BodyPartID(1)))
    );
}

/// A message no one signed is refused however many certificates are given, none among them, and so
/// is one of more signers than are verified, before its signatures: none of these is good.
#[test]
fn the_number_of_signers_is_bounded() {
    let (client, other) = (Key::new(), Key::new());
    let certificate = client.certificate("client", 1);
    let certificate = Certificate::from_der(&certificate).unwrap();
    for kind in Kind::both() {
        let unsigned = kind.signed(&[]);
        for certificates in [&[][..], core::slice::from_ref(&certificate)] {
            assert_eq!((kind.verify)(&unsigned, certificates), Err(CMCError::SignerCount));
        }

        let of = |key: &Key, count: usize| {
            let mut scratch = vec![0u8; 16384];
            let mut builder = SignedDataBuilder::<17>::new_bounded(&kind.content, &mut scratch)
                .with_content_type(kind.content_type.clone());
            for _ in 0..count {
                builder.add_signer(&by_name(&certificate), key.signer()).unwrap();
            }
            (builder.finish().unwrap(), vec![certificate.clone(); count])
        };
        assert_eq!(MAX_SIGNERS, 16);
        let (message, certificates) = of(&client, 16);
        assert_eq!((kind.verify)(&message, &certificates), Ok(kind.content.clone()));
        signature_refused((kind.verify)(&of(&other, 16).0, &certificates));
        let (message, certificates) = of(&other, 17);
        for certificates in [&certificates[..], &certificates[..1], &[]] {
            assert_eq!((kind.verify)(&message, certificates), Err(CMCError::TooManySigners));
        }
    }
}

#[test]
fn a_request_signed_by_the_requested_key() {
    let (client, other) = (Key::new(), Key::new());
    let identifier = client.identifier();
    let pkcs10 = pki_data(
        &[&other.pkcs10(Some(&other.identifier())), &client.pkcs10(Some(&identifier))],
        &[],
    );
    let crmf = pki_data(&[&other.pkcs10(None)], &[&client.crmf(9, Some(&identifier))]);
    for (content, id) in [(&pkcs10, BodyPartID(2)), (&crmf, BodyPartID(9))] {
        let attributes = SignerAttributes::new();
        let mut scratch = Vec::new();
        let message = sign_with_requested_key_vec_backed(
            content,
            id,
            client.signer(),
            &attributes,
            &mut scratch,
        )
        .unwrap()
        .finish()
        .unwrap();
        assert_eq!(verify_self_signed(&message), Ok(id));
        assert_eq!(verify_self_signed(&in_segments(&message, content)), Ok(id));
        // No certificate is there for it to pass as another's.
        assert_eq!(verify_request(&message, &[]), Err(CMCError::SignerCount));

        let mut fixed = [0u8; 1024];
        let mut out = [0u8; 2048];
        let len = sign_with_requested_key(content, id, client.signer(), &attributes, &mut fixed)
            .unwrap()
            .finish_out(&mut out)
            .unwrap();
        assert_eq!(verify_self_signed(&out[..len]), Ok(id));
        let short =
            sign_with_requested_key(content, id, client.signer(), &attributes, &mut fixed[..64]);
        assert!(matches!(short, Err(CMCError::CMS(_))));

        // The builder takes no second signer.
        let mut scratch = Vec::new();
        let mut builder = sign_with_requested_key_vec_backed(
            content,
            id,
            client.signer(),
            &attributes,
            &mut scratch,
        )
        .unwrap();
        let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&identifier));
        assert!(builder.add_signer(&sid, client.signer()).is_err());

        // Another key than the request's.
        let mut scratch = Vec::new();
        let message = sign_with_requested_key_vec_backed(
            content,
            id,
            other.signer(),
            &attributes,
            &mut scratch,
        )
        .unwrap()
        .finish()
        .unwrap();
        signature_refused(verify_self_signed(&message));
    }
}

/// RFC 10002 Section 3.2, the three rules for a request signed by the requested key and the one
/// signer there may be, each broken by itself.
#[test]
fn the_rules_for_the_requested_key() {
    let (client, other) = (Key::new(), Key::new());
    let identifier = client.identifier();
    let certificate = client.certificate("client", 1);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let sid = || SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&identifier));
    let refusal = |content: &[u8], signers: &[(&Key, SignerIdentifier<'_>)]| {
        verify_self_signed(&signed(content, oid::ID_CCT_PKI_DATA, signers, &[])).unwrap_err()
    };
    let one = [(&client, sid())];

    for kind in 0..2 {
        let content = |key: &Key, identifier: Option<&[u8]>| match kind {
            0 => pki_data(&[&key.pkcs10(identifier)], &[]),
            _ => pki_data(&[], &[&key.crmf(1, identifier)]),
        };
        assert_eq!(refusal(&content(&client, None), &one), CMCError::NoSubjectKeyIdentifier);
        let wrong = content(&client, Some(b"another"));
        assert_eq!(refusal(&wrong, &one), CMCError::NoRequestForSigner);
        let good = content(&client, Some(&identifier));
        let by_name = [(&client, by_name(&certificate))];
        assert_eq!(refusal(&good, &by_name), CMCError::SignerNotByKeyIdentifier);
        let two = [(&client, sid()), (&client, sid())];
        assert_eq!(refusal(&good, &two), CMCError::SignerCount);
        assert_eq!(refusal(&good, &[]), CMCError::SignerCount);

        // The writer holds to the same rule.
        for (content, id, error) in [
            (content(&client, None), 1, CMCError::NoSubjectKeyIdentifier),
            (
                good,
                5,
                CMCError::InvalidForCreation(
                    "the signer's request is not a PKCS #10 or CRMF request of the message",
                ),
            ),
        ] {
            let attributes = SignerAttributes::new();
            let mut scratch = Vec::new();
            let made = sign_with_requested_key_vec_backed(
                &content,
                BodyPartID(id),
                client.signer(),
                &attributes,
                &mut scratch,
            );
            assert_eq!(made.err(), Some(error));
        }
    }

    // No request at all, and one of several that asks for the extension.
    assert_eq!(refusal(&pki_data(&[], &[]), &one), CMCError::NoRequestForSigner);
    let several = [&client.pkcs10(None)[..], &other.pkcs10(Some(&other.identifier()))];
    assert_eq!(refusal(&pki_data(&several, &[]), &one), CMCError::NoRequestForSigner);
    // Two keys under one identifier, in either order; one key asked for twice is no matter.
    let (mine, theirs) = (client.pkcs10(Some(&identifier)), other.pkcs10(Some(&identifier)));
    for requests in [[&mine[..], &theirs], [&theirs[..], &mine]] {
        assert_eq!(refusal(&pki_data(&requests, &[]), &one), CMCError::AmbiguousSigner);
    }
    let twice = pki_data(&[&mine], &[&client.crmf(7, Some(&identifier))]);
    let message = signed(&twice, oid::ID_CCT_PKI_DATA, &one, &[]);
    assert_eq!(verify_self_signed(&message), Ok(BodyPartID(1)));
}

/// Extensions that do not decode in a request other than the signer's: the refusal says in which.
#[test]
fn a_request_with_extensions_that_do_not_decode() {
    let (client, other) = (Key::new(), Key::new());
    let identifier = client.identifier();
    // The identifier's OCTET STRING, in the extension's own, made a UTF8String.
    let spoil = |mut request: Vec<u8>, key: &Key| {
        let value = [&[0x04, 0x16, 0x04, 0x14][..], &key.identifier()].concat();
        let at = request.windows(value.len()).position(|w| w == value).unwrap();
        request[at + 2] = 0x0C;
        request
    };
    let pkcs10 = spoil(other.pkcs10(Some(&other.identifier())), &other);
    let crmf = spoil(other.crmf(7, Some(&other.identifier())), &other);
    let good = client.pkcs10(Some(&identifier));
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&identifier));
    for (content, id) in [(pki_data(&[&good, &pkcs10], &[]), 2), (pki_data(&[&good], &[&crmf]), 7)]
    {
        let signers = [(&client, sid.clone())];
        let message = signed(&content, oid::ID_CCT_PKI_DATA, &signers, &[]);
        let refused = |error: Option<CMCError>| {
            let id = BodyPartID(id);
            assert!(
                matches!(&error, Some(CMCError::InvalidRequestExtensions(at, PKIXError::ASN1(_))) if *at == id),
                "{error:?}"
            );
            assert!(format!("{}", error.unwrap()).contains(&format!("request {id} ")));
        };
        refused(verify_self_signed(&message).err());
        // The writer, asked to sign with that request's key, says the same.
        let (attributes, mut scratch) = (SignerAttributes::new(), Vec::new());
        let signer = other.signer();
        let made = sign_with_requested_key_vec_backed(
            &content,
            BodyPartID(id),
            signer,
            &attributes,
            &mut scratch,
        );
        refused(made.err());
    }
}

/// The attributes given with the signer are in the message, signed and unsigned.
#[test]
fn the_writer_keeps_the_signers_attributes() {
    let client = Key::new();
    let content = pki_data(&[&client.pkcs10(Some(&client.identifier()))], &[]);
    let ids = [new_oid!("1.3.6.1.4.1.22554.999.2"), new_oid!("1.3.6.1.4.1.22554.999.3")];
    let value = [0x04, 0x01, 0x07];
    let signed_attribute = [EncodedAttribute::new(ids[0].clone(), &value)];
    let unsigned_attribute = [EncodedAttribute::new(ids[1].clone(), &value)];
    let attributes =
        SignerAttributes::new().with_signed(&signed_attribute).with_unsigned(&unsigned_attribute);
    let (mut fixed, mut growing) = ([0u8; 1024], Vec::new());
    let (id, signer) = (BodyPartID(1), || client.signer());
    for message in [
        sign_with_requested_key(&content, id, signer(), &attributes, &mut fixed),
        sign_with_requested_key_vec_backed(&content, id, signer(), &attributes, &mut growing),
    ] {
        let message = message.unwrap().finish().unwrap();
        assert_eq!(verify_self_signed(&message), Ok(id));
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        let signer = data.signers().next().unwrap().unwrap();
        let unsigned = signer.unsigned_attrs.as_ref().unwrap();
        let signed = signer.signed_attrs.as_ref().unwrap();
        assert!(signed.iter().any(|a| a.unwrap().attr_type == ids[0]));
        assert!(unsigned.iter().any(|a| a.unwrap().attr_type == ids[1]));
    }
}

/// A body of one message in another, a changed octet, and content of another type.
#[test]
fn what_was_not_signed_is_refused() {
    let client = Key::new();
    let identifier = client.identifier();
    let certificate = client.certificate("client", 1);
    let certificates = [Certificate::from_der(&certificate).unwrap()];
    let request = client.pkcs10(Some(&identifier));
    let bodies: Vec<Vec<u8>> = [[0x11u8; 16], [0x22; 16]]
        .iter()
        .map(|nonce| {
            let mut scratch = Vec::new();
            let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
            builder.add_control(&SenderNonce(OctetString::new(nonce))).unwrap();
            let request = bouncycastle_pkix::pkcs::CertificationRequest::from_der(&request);
            builder.add_certification_request(&request.unwrap()).unwrap();
            builder.finish().unwrap().to_vec()
        })
        .collect();
    let mismatch = || CMCError::CMS(CMSError::MessageDigestMismatch);

    for sid in [by_name(&certificates[0]), by_key(&certificates[0])] {
        let message = signed(&bodies[0], oid::ID_CCT_PKI_DATA, &[(&client, sid.clone())], &[]);
        let at = message.windows(bodies[0].len()).position(|w| w == bodies[0]).unwrap();
        let mut swapped = message.clone();
        swapped[at..at + bodies[1].len()].copy_from_slice(&bodies[1]);
        assert_eq!(verify_request(&swapped, &certificates), Err(mismatch()));
        if matches!(sid, SignerIdentifier::SubjectKeyIdentifier(_)) {
            assert!(verify_self_signed(&message).is_ok());
            assert_eq!(verify_self_signed(&swapped), Err(mismatch()));
        }

        // The last octet is the signature's.
        let mut changed = message.clone();
        *changed.last_mut().unwrap() ^= 1;
        signature_refused(verify_request(&changed, &certificates));

        // A response is not a request, nor the other way about, nor is either id-data.
        let signers = [(&client, sid.clone())];
        let response = signed(&pki_response(), oid::ID_CCT_PKI_RESPONSE, &signers, &[]);
        assert_eq!(verify_response(&response, &certificates), Ok(pki_response()));
        assert_eq!(verify_request(&response, &certificates), Err(CMCError::ContentType));
        assert_eq!(verify_self_signed(&response), Err(CMCError::ContentType));
        assert_eq!(verify_response(&message, &certificates), Err(CMCError::ContentType));
        let data = signed(&bodies[0], new_oid!("1.2.840.113549.1.7.1"), &signers, &[]);
        assert_eq!(verify_request(&data, &certificates), Err(CMCError::ContentType));

        // The content held elsewhere.
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(&bodies[0], &mut scratch)
            .with_content_type(oid::ID_CCT_PKI_DATA)
            .detached();
        builder.add_signer(&sid, client.signer()).unwrap();
        let detached = builder.finish().unwrap();
        let absent = || CMCError::CMS(CMSError::NoEncapsulatedContent);
        assert_eq!(verify_request(&detached, &certificates), Err(absent()));
        assert_eq!(verify_self_signed(&detached), Err(absent()));
    }
}

/// A verified message whose parts are numbered wrongly can still be answered, and says so when
/// its numbers are checked.
#[test]
fn a_verified_request_with_a_repeated_number() {
    let client = Key::new();
    let certificate = client.certificate("client", 1);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    for octet in [1u8, 2] {
        builder.add_control(&SenderNonce(OctetString::new(&[octet; 4]))).unwrap();
    }
    let mut content = builder.finish().unwrap().to_vec();
    let second = content.windows(3).rposition(|w| w == [0x02, 0x01, 0x02]).unwrap();
    content[second + 2] = 1;
    let message = signed(&content, oid::ID_CCT_PKI_DATA, &[(&client, by_name(&certificate))], &[]);
    let mut scratch = Vec::new();
    let message = signed_data(&message, &mut scratch);
    let verified = CertificateSignedRequest::verify(
        &message,
        &[certificate],
        AnyKeyVerifierProvider::from_spki,
    )
    .unwrap();
    let repeated = || CMCError::RepeatedBodyPartID(BodyPartID(1));
    assert_eq!(verified.pki_data().err(), Some(repeated()));
    let read = PKIData::from_ber_allow_any_body_part_id(verified.content(), &Config::BER).unwrap();
    assert_eq!(read.check_body_part_ids(), Err(repeated()));
    assert_eq!(PKIData::from_der(&pki_data(&[], &[])).unwrap().check_body_part_ids(), Ok(()));
    let response = pki_response();
    let response = bouncycastle_pkix::cmc::PKIResponse::from_der(&response).unwrap();
    assert_eq!(response.check_body_part_ids(), Ok(()));
}

/// The same of a request signed by the requested key.
#[test]
fn a_self_signed_request_with_a_repeated_number() {
    let (client, other) = (Key::new(), Key::new());
    let identifier = client.identifier();
    let mut content = pki_data(
        &[&client.pkcs10(Some(&identifier)), &other.pkcs10(Some(&other.identifier()))],
        &[],
    );
    // The second request's number, before its CertificationRequest.
    let request = [0x02, 0x01, 0x02, 0x30];
    let at = content.windows(4).position(|w| w == request).unwrap();
    content[at + 2] = 1;
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&identifier));
    let message = signed(&content, oid::ID_CCT_PKI_DATA, &[(&client, sid)], &[]);
    let mut scratch = Vec::new();
    let message = signed_data(&message, &mut scratch);
    let verified = SelfSignedRequest::verify(&message, AnyKeyVerifierProvider::from_spki).unwrap();
    let repeated = || CMCError::RepeatedBodyPartID(BodyPartID(1));
    assert_eq!(verified.pki_data_of_unidentified_sender().err(), Some(repeated()));
    let content = verified.content_of_unidentified_sender();
    let read = PKIData::from_ber_allow_any_body_part_id(content, &Config::BER).unwrap();
    assert_eq!(read.check_body_part_ids(), Err(repeated()));
}

/// A request that is refused is read for the answer as it is, with a repeated number too.
#[test]
fn an_unauthenticated_request_is_read() {
    // Two controls of the number 1.
    let content = {
        let control = [0x30, 8, 0x02, 1, 1, 0x06, 1, 0x2A, 0x31, 0];
        let controls = [&[0x30, 20][..], &control, &control].concat();
        [&[0x30, 28][..], &controls, &[0x30, 0, 0x30, 0, 0x30, 0]].concat()
    };
    let read = |content_type, detached| {
        let mut builder = SignedDataBuilder::new(&content, &mut []).with_content_type(content_type);
        if detached {
            builder = builder.detached();
        }
        let message = builder.finish().unwrap();
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        unauthenticated_pki_data(&data.encap_content_info).map(|data| data.check_body_part_ids())
    };
    let repeated = CMCError::RepeatedBodyPartID(BodyPartID(1));
    assert_eq!(read(oid::ID_CCT_PKI_DATA, false), Ok(Err(repeated)));
    assert_eq!(read(oid::ID_CCT_PKI_RESPONSE, false), Err(CMCError::ContentType));
    let none = CMCError::CMS(CMSError::NoEncapsulatedContent);
    assert_eq!(read(oid::ID_CCT_PKI_DATA, true), Err(none));
}

/// A Full PKI Response with its certificates in the order given, whatever that is.
#[test]
fn a_response_has_its_certificates_in_order() {
    let ca = Key::new();
    let ders: Vec<_> = (1..=3).map(|n| ca.certificate(&format!("CA {n}"), n)).collect();
    let mut certificates: Vec<_> =
        ders.iter().map(|der| Certificate::from_der(der).unwrap()).collect();
    for _ in 0..2 {
        certificates.reverse();
        let signers = [(&ca, by_name(&certificates[0]))];
        let message = signed(&pki_response(), oid::ID_CCT_PKI_RESPONSE, &signers, &certificates);
        assert_eq!(verify_response(&message, &certificates[..1]), Ok(pki_response()));
        let mut scratch = Vec::new();
        let read = signed_data(&message, &mut scratch);
        let read: Vec<_> = read.certificates().map(Result::unwrap).collect();
        assert_eq!(read, certificates);
    }
}

/// A signed-data builder without a signer writes a Simple PKI Response, and nothing else is one.
#[test]
fn a_simple_response() {
    let ca = Key::new();
    let ders: Vec<_> = (1..=3).map(|n| ca.certificate(&format!("CA {n}"), n)).collect();
    let mut certificates: Vec<_> =
        ders.iter().map(|der| Certificate::from_der(der).unwrap()).collect();
    certificates.swap(0, 2);
    let message = SignedDataBuilder::new(&[], &mut [])
        .detached()
        .with_certificates(&certificates)
        .finish()
        .unwrap();
    // version 1, no digest algorithms, id-data with no content, the certificates, no signers.
    let fields =
        [&[0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x0B][..], &der(&new_oid!("1.2.840.113549.1.7.1"))]
            .concat();
    assert!(message.windows(fields.len()).any(|w| w == fields));
    assert!(message.ends_with(&[0x31, 0x00]));

    fn read(message: &[u8]) -> Result<Vec<Vec<u8>>, CMCError> {
        let mut scratch = Vec::new();
        let response = SimplePKIResponse::from_signed_data(signed_data(message, &mut scratch))?;
        assert_eq!(response.unauthenticated_crls().count(), 0);
        Ok(response.unauthenticated_certificates().map(|c| der(&c.unwrap())).collect())
    }
    assert_eq!(read(&message).unwrap(), [&ders[2][..], &ders[1], &ders[0]]);

    let with = |detached: bool, content_type: Option<OID<'static>>, signer: bool, certs: bool| {
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(&[], &mut scratch);
        if certs {
            builder = builder.with_certificates(&certificates);
        }
        if detached {
            builder = builder.detached();
        }
        if let Some(content_type) = content_type {
            builder = builder.with_content_type(content_type);
        }
        if signer {
            builder.add_signer(&by_name(&certificates[0]), ca.signer()).unwrap();
        }
        builder.finish().unwrap()
    };
    assert_eq!(read(&with(true, None, false, true)).unwrap().len(), 3);
    for message in [
        with(false, None, false, true),
        with(true, Some(oid::ID_CCT_PKI_RESPONSE), false, true),
        with(true, None, true, true),
    ] {
        assert_eq!(read(&message), Err(CMCError::NotCertsOnly));
    }
    assert_eq!(read(&with(true, None, false, false)), Err(CMCError::NoCertificates));
}

/// The short way of writing one gives the same octets, and has no room for a signer.
#[test]
fn certificates_only() {
    let ca = Key::new();
    let ders = [2, 1].map(|n| ca.certificate(&format!("CA {n}"), n));
    let certificates = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let long = SignedDataBuilder::new(&[], &mut []).detached().with_certificates(&certificates);
    let short = SignedDataBuilder::new_certificates_only(&certificates).finish().unwrap();
    assert_eq!(short, long.finish().unwrap());
    let mut scratch = Vec::new();
    let response = SimplePKIResponse::from_signed_data(signed_data(&short, &mut scratch)).unwrap();
    assert!(response.unauthenticated_certificates().map(|c| der(&c.unwrap())).eq(ders.clone()));

    let mut builder = SignedDataBuilder::new_certificates_only(&certificates);
    let refused = builder.add_signer(&by_name(&certificates[0]), ca.signer());
    assert!(
        matches!(&refused, Err(CMSError::ASN1(e)) if *e.kind() == ErrorKind::CapacityExceeded),
        "{refused:?}"
    );
}

/// The certificate for a key is found wherever it is, one that is there twice is one, and of two
/// that differ neither is given.
#[test]
fn the_certificate_for_a_key() {
    let (key, other) = (Key::new(), Key::new());
    let ders = [
        other.certificate("other", 1),
        key.certificate("client", 2),
        key.certificate("client", 3),
        other.certificate("other", 4),
    ];
    let all = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let [first, mine, renewed, last] = &all;
    for (list, expected) in [
        (vec![], Ok(None)),
        (vec![first, last], Ok(None)),
        (vec![mine], Ok(Some(mine))),
        (vec![mine, first, last], Ok(Some(mine))),
        (vec![first, last, renewed], Ok(Some(renewed))),
        (vec![mine, first, mine], Ok(Some(mine))),
        (vec![mine, renewed], Err(CMSError::SeveralCertificates)),
        (vec![renewed, first, mine, last], Err(CMSError::SeveralCertificates)),
    ] {
        let list: Vec<_> = list.into_iter().cloned().collect();
        let message = SignedDataBuilder::new_certificates_only(&list).finish().unwrap();
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        let expected = expected.map(|found| found.cloned());
        assert_eq!(data.find_unvalidated_certificate_for_key(&key.spki()), expected);
        if !list.is_empty() {
            let response = SimplePKIResponse::from_signed_data(data).unwrap();
            assert_eq!(response.find_unvalidated_certificate_for_key(&key.spki()), expected);
        }
    }

    // One that does not decode, after the one that is looked for: the version is an OCTET STRING.
    let list = [mine.clone(), first.clone()];
    let mut message = SignedDataBuilder::new_certificates_only(&list).finish().unwrap();
    let version = [0xA0, 3, 0x02, 1, 2];
    let at = message.windows(5).rposition(|w| w == version).unwrap();
    message[at + 2] = 0x04;
    let mut scratch = Vec::new();
    let found =
        signed_data(&message, &mut scratch).find_unvalidated_certificate_for_key(&key.spki());
    assert!(matches!(found, Err(CMSError::ASN1(_))), "{found:?}");
}

/// The CRLs of a Simple PKI Response, in the order they were given.
#[test]
fn a_simple_response_has_its_crls() {
    let ca = Key::new();
    let certificate = ca.certificate("CA", 1);
    let certificates = [Certificate::from_der(&certificate).unwrap()];
    let ders = [2, 1].map(|day| {
        let this_update = Time::new(2026, 12, day, 0, 0, 0).unwrap();
        CRLBuilder::new(certificates[0].tbs().subject.clone(), this_update)
            .sign(ca.signer())
            .unwrap()
    });
    let crls = ders.each_ref().map(|der| CertificateList::from_der(der).unwrap());
    let message = SignedDataBuilder::new(&[], &mut [])
        .detached()
        .with_certificates(&certificates)
        .with_crls(&crls)
        .finish()
        .unwrap();
    let mut scratch = Vec::new();
    let response =
        SimplePKIResponse::from_signed_data(signed_data(&message, &mut scratch)).unwrap();
    assert!(response.unauthenticated_crls().map(|crl| der(&crl.unwrap())).eq(ders));
}

/// A signer as a program has one for a key in a device: it holds an algorithm identifier and the two
/// ends of a channel, and the key is elsewhere.
struct RemoteSigner {
    algorithm: AlgorithmIdentifier<'static>,
    content: Vec<u8>,
    ask: Sender<Vec<u8>>,
    signature: Receiver<Vec<u8>>,
}

impl RemoteSigner {
    /// The signer, and the device that has `key`.
    fn connect(key: Key) -> (Self, JoinHandle<()>) {
        let algorithm = key.signer().algorithm_identifier();
        let ((ask, asked), (sign, signature)) = (channel::<Vec<u8>>(), channel());
        let device = spawn(move || {
            for content in asked {
                let mut signer = key.signer();
                signer.do_update(&content);
                let mut out = vec![0; signer.max_signature_value_len()];
                let len = signer.do_final_out(&mut out).unwrap();
                out.truncate(len);
                sign.send(out).unwrap();
            }
        });
        (RemoteSigner { algorithm, content: Vec::new(), ask, signature }, device)
    }
}

impl ContentSigner for RemoteSigner {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.algorithm.clone()
    }

    fn max_signature_value_len(&self) -> usize {
        72
    }

    fn do_update(&mut self, data: &[u8]) {
        self.content.extend_from_slice(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.ask.send(self.content).unwrap();
        let signature = self.signature.recv().unwrap();
        out[..signature.len()].copy_from_slice(&signature);
        Ok(signature.len())
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        Ok(AlgorithmIdentifier::new(ID_SHA256))
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(SHA256::hash_out(content, out))
    }
}

/// A request and a response signed by a key that the process signing them does not have.
#[test]
fn a_message_signed_with_a_certificate() {
    for request in [true, false] {
        let key = Key::new();
        let certificate = key.certificate("signer", 1);
        let certificate = [Certificate::from_der(&certificate).unwrap()];
        let (signer, device) = RemoteSigner::connect(key);
        let pkcs10 = Key::new().pkcs10(None);
        let content = if request { pki_data(&[&pkcs10], &[]) } else { pki_response() };
        let mut scratch = [0; 1024];
        let message = if request {
            sign_pki_data(&content, &certificate[0], signer, &mut scratch)
        } else {
            sign_pki_response(&content, &certificate[0], signer, &mut scratch)
        };
        let message = message.unwrap().finish().unwrap();
        device.join().unwrap();

        let verified = if request {
            verify_request(&message, &certificate)
        } else {
            verify_response(&message, &certificate)
        };
        assert_eq!(verified.as_deref(), Ok(&content[..]));
        let mut scratch = Vec::new();
        let data = signed_data(&message, &mut scratch);
        assert_eq!(data.certificates().count(), 0);
        assert_eq!(data.signers().next().unwrap().unwrap().sid, by_name(&certificate[0]));
        // The certificate is there if the caller puts it there.
        let refused = unvalidated_sole_signer_certificate(&data).unwrap_err();
        assert_eq!(refused, CMCError::NoSignerCertificate);
    }
}

/// The forms over a `Vec` write the same message, with what the caller adds beside it, and each
/// takes its own content alone.
#[test]
fn a_message_signed_with_a_certificate_into_a_vec() {
    let key = Key::new();
    let ders = [key.certificate("signer", 1), key.certificate("another", 2)];
    let certificates = ders.each_ref().map(|der| Certificate::from_der(der).unwrap());
    let (request, response) = (pki_data(&[&key.pkcs10(None)], &[]), pki_response());

    let mut scratch = Vec::new();
    let message = sign_pki_data_vec_backed(&request, &certificates[0], key.signer(), &mut scratch)
        .unwrap()
        .with_certificates(&certificates)
        .finish()
        .unwrap();
    assert_eq!(verify_request(&message, &certificates[..1]), Ok(request.clone()));
    let mut buffer = Vec::new();
    let data = signed_data(&message, &mut buffer);
    assert_eq!(unvalidated_sole_signer_certificate(&data).as_ref(), Ok(&certificates[0]));
    let message =
        sign_pki_response_vec_backed(&response, &certificates[1], key.signer(), &mut scratch)
            .unwrap()
            .with_certificates(&certificates)
            .finish()
            .unwrap();
    assert_eq!(verify_response(&message, &certificates[1..]), Ok(response.clone()));
    let mut buffer = Vec::new();
    let data = signed_data(&message, &mut buffer);
    assert!(data.certificates().map(Result::unwrap).eq(certificates.clone()));

    // A response given as a request, and the other way about.
    let (certificate, mut fixed) = (&certificates[0], [0; 1024]);
    for refused in [
        sign_pki_data(&response, certificate, key.signer(), &mut fixed).map(|_| ()),
        sign_pki_response(&request, certificate, key.signer(), &mut fixed).map(|_| ()),
        sign_pki_data_vec_backed(&response, certificate, key.signer(), &mut scratch).map(|_| ()),
        sign_pki_response_vec_backed(&request, certificate, key.signer(), &mut scratch).map(|_| ()),
    ] {
        assert!(matches!(refused, Err(CMCError::ASN1(_))), "{refused:?}");
    }
}

/// RFC 10002 Section 3.2.3: one CMC Unsigned Data attribute, and the same in every signer.
#[test]
fn unsigned_data() {
    let keys = [Key::new(), Key::new()];
    let value = |octet: u8| {
        let path = [BodyPartID(3)];
        let content = [0x04, 0x01, octet];
        let data = CMCUnsignedData {
            body_part_path: BodyPartPath::from_slice(&path),
            identifier: new_oid!("1.3.6.1.4.1.22554.999.1"),
            content: Any::from_der(&content).unwrap(),
        };
        data.encode().unwrap()
    };
    let (one, two) = (value(1), value(2));
    let content = pki_data(&[], &[]);
    let message = |values: [Option<&[u8]>; 2]| {
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(&content, &mut scratch)
            .with_content_type(oid::ID_CCT_PKI_DATA);
        for (key, value) in keys.iter().zip(values) {
            let attribute =
                value.map(|value| [EncodedAttribute::new(oid::ID_AA_CMC_UNSIGNED_DATA, value)]);
            let attributes = match &attribute {
                Some(attribute) => SignerAttributes::new().with_unsigned(attribute),
                None => SignerAttributes::new(),
            };
            let identifier = key.identifier();
            let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&identifier));
            builder.add_signer_with_attributes(&sid, key.signer(), &attributes).unwrap();
        }
        builder.finish().unwrap()
    };
    let read = |message: &[u8]| -> Result<Vec<Vec<u8>>, CMCError> {
        let mut scratch = Vec::new();
        let data = signed_data(message, &mut scratch);
        CMCUnsignedData::in_signed_data(&data)?.map(|v| v?.encode()).collect()
    };
    assert_eq!(read(&message([None, None])), Ok(vec![]));
    assert_eq!(read(&message([Some(&one), Some(&one)])), Ok(vec![one.clone()]));
    for values in [[Some(&one[..]), Some(&two[..])], [None, Some(&one)], [Some(&one), None]] {
        assert_eq!(read(&message(values)), Err(CMCError::UnsignedData));
    }

    // Another attribute beside it, before it and after it in the set.
    let long = [&[0x04, 0x40][..], &[0; 0x40]].concat();
    for other in [&[0x05, 0x00][..], &long] {
        let attributes = [
            EncodedAttribute::new(new_oid!("1.3.6.1.4.1.22554.999.2"), other),
            EncodedAttribute::new(oid::ID_AA_CMC_UNSIGNED_DATA, &one),
        ];
        let attributes = SignerAttributes::new().with_unsigned(&attributes);
        let mut scratch = Vec::new();
        let mut builder = SignedDataBuilder::new_vec_backed(&content, &mut scratch)
            .with_content_type(oid::ID_CCT_PKI_DATA);
        let identifier = keys[0].identifier();
        let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&identifier));
        builder.add_signer_with_attributes(&sid, keys[0].signer(), &attributes).unwrap();
        assert_eq!(read(&builder.finish().unwrap()), Ok(vec![one.clone()]));
    }

    // Twice in one signer, and without a value: as no builder writes it.
    let good = message([Some(&one), Some(&one)]);
    let attribute = {
        let id = der(&oid::ID_AA_CMC_UNSIGNED_DATA);
        let at = good.windows(id.len()).position(|w| w == id).unwrap() - 2;
        good[at..at + 2 + usize::from(good[at + 1])].to_vec()
    };
    let empty =
        [&[0x30, attribute[3] + 4][..], &der(&oid::ID_AA_CMC_UNSIGNED_DATA), &[0x31, 0]].concat();
    for new in [[&attribute[..], &attribute].concat(), empty] {
        let mut scratch = Vec::new();
        let mut data = signed_data(&good, &mut scratch);
        let mut signer = data.signers().next().unwrap().unwrap();
        let set = [&[0x31, new.len() as u8][..], &new].concat();
        let mut reader = bouncycastle_pkix::asn1::SliceReader::new(&set, &Config::BER);
        signer.unsigned_attrs = Some(reader.read().unwrap());
        let signers = [signer];
        data.signer_infos = bouncycastle_pkix::asn1::SetOf::from_slice(&signers);
        let refused = CMCUnsignedData::in_signed_data(&data).err();
        assert_eq!(refused, Some(CMCError::UnsignedData));
    }
}

/// The public numbers of a request the writer is asked to sign are checked.
#[test]
fn the_writer_reads_what_it_signs() {
    let client = Key::new();
    let mut scratch = Vec::new();
    let attributes = SignerAttributes::new();
    let made = sign_with_requested_key_vec_backed(
        b"no PKIData",
        BodyPartID(1),
        client.signer(),
        &attributes,
        &mut scratch,
    );
    assert!(matches!(made, Err(CMCError::ASN1(_))));
}

/// No octet of a message is shown.
#[test]
fn debug_shows_lengths() {
    let client = Key::new();
    let certificate = client.certificate("client", 1);
    let certificates = [Certificate::from_der(&certificate).unwrap()];
    let content = pki_data(&[&client.pkcs10(Some(&client.identifier()))], &[]);
    let signers = [(&client, by_key(&certificates[0]))];
    let message = signed(&content, oid::ID_CCT_PKI_DATA, &signers, &[]);
    let mut scratch = Vec::new();
    let data = signed_data(&message, &mut scratch);
    let provider = AnyKeyVerifierProvider::from_spki;
    let verified = CertificateSignedRequest::verify(&data, &certificates, provider).unwrap();
    let shown = format!("CertificateSignedRequest(<{} octets>)", content.len());
    assert_eq!(format!("{verified:?}"), shown);
    let verified = SelfSignedRequest::verify(&data, provider).unwrap();
    assert!(matches!(verified.signing_request(), TaggedRequest::tcr(_)));
    assert_eq!(format!("{verified:?}"), format!("SelfSignedRequest(<{} octets>)", content.len()));

    let response = pki_response();
    let message = signed(&response, oid::ID_CCT_PKI_RESPONSE, &signers, &[]);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let verified =
        CertificateSignedResponse::verify(&info.signed_data().unwrap(), &certificates, provider);
    let shown = format!("CertificateSignedResponse(<{} octets>)", response.len());
    assert_eq!(format!("{:?}", verified.unwrap()), shown);
    let simple = SignedDataBuilder::new(&[], &mut [])
        .detached()
        .with_certificates(&certificates)
        .finish()
        .unwrap();
    let info = ContentInfo::from_ber(&simple, &mut []).unwrap();
    let simple = SimplePKIResponse::from_signed_data(info.signed_data().unwrap()).unwrap();
    assert_eq!(format!("{simple:?}"), "SimplePKIResponse(<1 certificates>)");
}

/// What a request's lists hold is read before any request is given, whichever request is the bad
/// one: a certificate issued for the first cannot be taken back for the second.
#[test]
fn the_lists_in_the_requests_are_read_first() {
    let keys = [Key::new(), Key::new()];
    let pkcs10 = keys.each_ref().map(|key| key.pkcs10(Some(&key.identifier())));
    let crmf = keys[0].crmf(100, Some(&keys[0].identifier()));
    let tlv = |tag: u8, parts: &[&[u8]]| {
        let contents = parts.concat();
        let len = (contents.len() as u16).to_be_bytes();
        [&[tag, 0x82, len[0], len[1]][..], &contents].concat()
    };
    // A CRMF request numbered 201, with one control and, which no builder writes, a regInfo.
    let list = [0x30, 9, 0x30, 7, 0x06, 2, 0x2A, 7, 0x0C, 1, b'c'];
    let subject = [0xA5, 14, 0x30, 12, 0x31, 10, 0x30, 8, 0x06, 3, 0x55, 4, 3, 0x0C, 1, b'x'];
    let request = tlv(0x30, &[&[0x02, 2, 0, 201], &tlv(0x30, &[&subject]), &list]);
    let requests = [
        tlv(0xA0, &[&[0x02, 1, 1], &pkcs10[0]]),
        tlv(0xA0, &[&[0x02, 1, 2], &pkcs10[1]]),
        tlv(0xA1, &[&crmf[if crmf[1] == 0x81 { 3 } else { 4 }..]]),
        tlv(0xA1, &[&request, &list]),
    ]
    .concat();
    let good = tlv(0x30, &[&[0x30, 0], &tlv(0x30, &[&requests]), &[0x30, 0, 0x30, 0]]);
    let read = PKIData::from_ber_with(&good, &Config::BER).unwrap();
    let numbers = read.requests().unwrap().map(|(id, _)| id);
    assert!(numbers.eq([1, 2, 100, 201].map(BodyPartID)));

    // The OBJECT IDENTIFIER that an element starts with made an OCTET STRING, in the nth place.
    let changed = |oid: &[u8], n: usize| {
        let at = good.windows(oid.len()).enumerate().filter(|(_, w)| *w == oid).nth(n).unwrap().0;
        let mut bad = good.clone();
        bad[at] = 0x04;
        bad
    };
    let refusal = |bad: &[u8]| {
        let read = PKIData::from_ber_with(bad, &Config::BER).unwrap();
        let refused = read.requests().map(|requests| requests.count()).unwrap_err();
        let also = read.requests_as_received().map(|requests| requests.count());
        assert_eq!(also.as_ref(), Err(&refused));
        refused
    };
    let subject_key_identifier = [0x06, 3, 0x55, 0x1D, 0x0E];
    for (n, id) in [(0, 1), (1, 2), (2, 100)] {
        let refused = refusal(&changed(&subject_key_identifier, n));
        assert!(
            matches!(refused, CMCError::InvalidRequestExtensions(number, _) if number == BodyPartID(id)),
            "{n}: {refused:?}"
        );
    }
    let extension_request = [0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 9, 0x0E];
    // The extensions themselves, in the SET OF the attribute's values, which are no SEQUENCE.
    for (n, id) in [(0, 1), (1, 2)] {
        let mut bad = changed(&extension_request, n);
        let at = bad.iter().zip(&good).position(|(bad, good)| bad != good).unwrap();
        bad[at] = 0x06;
        assert_eq!((bad[at + 11], bad[at + 13]), (0x31, 0x30));
        bad[at + 13] = 0x31;
        let refused = refusal(&bad);
        assert!(
            matches!(refused, CMCError::InvalidRequestExtensions(number, _) if number == BodyPartID(id)),
            "{n}: {refused:?}"
        );
    }
    let common_name = [0x06, 3, 0x55, 4, 3];
    let other = [0x06, 2, 0x2A, 7];
    for (oid, n) in [
        (&extension_request[..], 0),
        (&extension_request, 1),
        (&common_name, 0),
        (&common_name, 1),
        (&common_name, 2),
        (&common_name, 3),
        // The control and the regInfo.
        (&other, 0),
        (&other, 1),
    ] {
        let refused = refusal(&changed(oid, n));
        assert!(matches!(refused, CMCError::ASN1(_)), "{oid:?} {n}: {refused:?}");
    }
}
