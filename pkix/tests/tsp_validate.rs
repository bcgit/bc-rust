//! What `TimeStampResp::validate` holds a response to (RFC 3161 Section 2.4.2), one refusal
//! at a time, over tokens a TSA made here signs.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

#[path = "ber_common/mod.rs"]
mod ber_common;
#[path = "tsp_common/mod.rs"]
mod common;

use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::asn1::{Config, Int, oid};
use bouncycastle_pkix::cms::{CMSError, oid as cms_oid};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA384};
use bouncycastle_pkix::tsp::{
    MessageImprint, PKIFailureInfo, PKIStatus, PKIStatusInfo, TSPError, TSTInfo, TimeStampReq,
    TimeStampResp, TimeStampToken, oid as tsp_oid, time_stamp_resp_out,
};
use common::{
    Handmade, POLICY, Tsa, gen_time, granted, handmade_token, seq, signing_certificate_v2, tlv,
    token, tsa,
};

const DIGEST: [u8; 32] = [0x6B; 32];

fn nonce() -> Int<'static> {
    Int::new(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48]).unwrap()
}

/// The request the tests answer: a nonce and the TSA's policy.
fn request() -> TimeStampReq<'static> {
    TimeStampReq::new(MessageImprint::new(ID_SHA256, &DIGEST))
        .with_nonce(nonce())
        .with_policy(POLICY)
}

/// The `TSTInfo` that answers [`request`], for a test to spoil.
fn answer() -> TSTInfo<'static> {
    let mut info = TSTInfo::new(
        POLICY,
        MessageImprint::new(ID_SHA256, &DIGEST),
        Int::new(&[0x2A]).unwrap(),
        gen_time(),
    );
    info.nonce = Some(nonce());
    info
}

/// What `validate` makes of a granted response carrying a token over `info`.
fn validated(tsa: &Tsa, request: &TimeStampReq<'_>, info: &TSTInfo<'_>) -> Result<(), TSPError> {
    let response = granted(&token::<SHA256>(tsa, info, false));
    TimeStampResp::from_ber(&response, &mut []).unwrap().validate(request).map(|_| ())
}

#[test]
fn the_answer_as_requested_is_accepted_under_either_granted_status() {
    let tsa = tsa();
    assert_eq!(validated(&tsa, &request(), &answer()), Ok(()));

    let token = token::<SHA256>(&tsa, &answer(), false);
    let mut with_mods = PKIStatusInfo::granted();
    with_mods.status = PKIStatus::grantedWithMods;
    let mut out = vec![0u8; token.len() + 16];
    let len = time_stamp_resp_out(&with_mods, Some(&token), &mut out).unwrap();
    let response = TimeStampResp::from_ber(&out[..len], &mut []).unwrap();
    assert_eq!(response.status.status, PKIStatus::grantedWithMods);
    let validated = response.validate(&request()).unwrap();
    assert_eq!(*validated.tst_info(), answer());
}

#[test]
fn a_status_that_is_not_granted_is_refused_with_the_status() {
    for status in [
        PKIStatus::rejection,
        PKIStatus::waiting,
        PKIStatus::revocationWarning,
        PKIStatus::revocationNotification,
    ] {
        let mut scratch = [0u8; 8];
        let mut info = PKIStatusInfo::rejection(
            PKIFailureInfo::from_bits(PKIFailureInfo::badAlg, &mut scratch).unwrap(),
        );
        info.status = status;
        let mut out = [0u8; 32];
        let len = time_stamp_resp_out(&info, None, &mut out).unwrap();
        let response = TimeStampResp::from_ber(&out[..len], &mut []).unwrap();
        assert_eq!(response.validate(&request()).err(), Some(TSPError::NotGranted(status)));
    }
    let response = common::hex(common::RESPONSE_4);
    let response = TimeStampResp::from_ber(&response, &mut []).unwrap();
    assert_eq!(
        response.validate(&request()).err(),
        Some(TSPError::NotGranted(PKIStatus::rejection))
    );
}

#[test]
fn a_token_is_present_exactly_when_the_status_is_granted() {
    let tsa = tsa();
    let token = token::<SHA256>(&tsa, &answer(), false);
    // The encoder refuses both, so the responses are put together here.
    for status in [0u8, 1] {
        let response = seq(&[&seq(&[&tlv(0x02, &[status])])]);
        let response = TimeStampResp::from_ber(&response, &mut []).unwrap();
        assert_eq!(response.validate(&request()).err(), Some(TSPError::MissingToken));
    }
    for status in 2..=5u8 {
        let response = seq(&[&seq(&[&tlv(0x02, &[status])]), &token]);
        let response = TimeStampResp::from_ber(&response, &mut []).unwrap();
        assert_eq!(response.validate(&request()).err(), Some(TSPError::UnexpectedToken));
    }
}

#[test]
fn another_imprint_is_refused() {
    let tsa = tsa();
    let mut other_hash = answer();
    let other = [0x6C; 32];
    other_hash.message_imprint = MessageImprint::new(ID_SHA256, &other);
    assert_eq!(validated(&tsa, &request(), &other_hash), Err(TSPError::MessageImprintMismatch));
    let mut other_algorithm = answer();
    other_algorithm.message_imprint = MessageImprint::new(ID_SHA384, &DIGEST);
    assert_eq!(
        validated(&tsa, &request(), &other_algorithm),
        Err(TSPError::MessageImprintMismatch)
    );
}

#[test]
fn a_nonce_sent_must_come_back_the_same() {
    let tsa = tsa();
    let mut absent = answer();
    absent.nonce = None;
    assert_eq!(validated(&tsa, &request(), &absent), Err(TSPError::NonceMismatch));
    let mut other = answer();
    other.nonce = Some(Int::new(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x49]).unwrap());
    assert_eq!(validated(&tsa, &request(), &other), Err(TSPError::NonceMismatch));

    // Without a nonce in the request, the token's is not compared.
    let no_nonce = TimeStampReq::new(MessageImprint::new(ID_SHA256, &DIGEST));
    assert_eq!(validated(&tsa, &no_nonce, &absent), Ok(()));
    assert_eq!(validated(&tsa, &no_nonce, &answer()), Ok(()));
}

#[test]
fn a_policy_requested_must_be_the_tokens() {
    let tsa = tsa();
    let mut other = answer();
    other.policy = oid!("1.3.6.1.4.1.22554.5.2");
    assert_eq!(validated(&tsa, &request(), &other), Err(TSPError::PolicyMismatch));

    // Without a policy in the request, the TSA's own stands.
    let no_policy = TimeStampReq::new(MessageImprint::new(ID_SHA256, &DIGEST)).with_nonce(nonce());
    assert_eq!(validated(&tsa, &no_policy, &other), Ok(()));
}

/// A granted response around a handmade token over `content` of type `e_content_type`.
fn handmade_response(tsa: &Tsa, parts: &Handmade<'_>) -> Vec<u8> {
    granted(&handmade_token(tsa, parts))
}

#[test]
fn a_token_that_is_not_one_is_refused() {
    let tsa = tsa();
    let mut encoded = [0u8; 256];
    let len = answer().encode_out(&mut encoded).unwrap();
    let content = &encoded[..len];
    let attributes = || Some(vec![signing_certificate_v2(&tsa.certificate)]);
    let refusal = |parts: &Handmade<'_>| {
        let response = handmade_response(&tsa, parts);
        TimeStampResp::from_ber(&response, &mut []).unwrap().validate(&request()).err()
    };

    // The handmade token is accepted as it should be made.
    assert_eq!(refusal(&good_parts(content, attributes())), None);

    // The content type is not id-ct-TSTInfo.
    let data = Handmade { e_content_type: cms_oid::ID_DATA, ..good_parts(content, attributes()) };
    assert_eq!(refusal(&data), Some(TSPError::NotTimeStampToken));
    // No content.
    let detached = Handmade { content: None, ..good_parts(content, attributes()) };
    assert_eq!(refusal(&detached), Some(TSPError::CMS(CMSError::NoEncapsulatedContent)));
    // Two signers, and none.
    let two = Handmade { signers: 2, ..good_parts(content, attributes()) };
    assert_eq!(refusal(&two), Some(TSPError::SignerCount));
    let none = Handmade { signers: 0, ..good_parts(content, attributes()) };
    assert_eq!(refusal(&none), Some(TSPError::SignerCount));
    // Content that is not a TSTInfo, or is one and more.
    let not_info = Handmade { content: Some(&[0x30, 0x00]), ..good_parts(content, attributes()) };
    assert!(matches!(refusal(&not_info), Some(TSPError::ASN1(_))));
    let mut trailing = content.to_vec();
    trailing.push(0x00);
    let trailing = Handmade { content: Some(&trailing), ..good_parts(content, attributes()) };
    assert!(matches!(refusal(&trailing), Some(TSPError::ASN1(_))));
    // A TSTInfo of another version.
    let mut version_2 = answer();
    version_2.version = 2;
    let len = version_2.encode_out(&mut encoded).unwrap();
    let version_2 = Handmade { content: Some(&encoded[..len]), ..good_parts(&[], attributes()) };
    assert_eq!(refusal(&version_2), Some(TSPError::UnsupportedVersion));

    // A ContentInfo that is not signed-data.
    let not_signed = seq(&[&common::oid(&cms_oid::ID_DATA), &tlv(0xA0, &tlv(0x04, b"x"))]);
    let response = granted(&not_signed);
    assert_eq!(
        TimeStampResp::from_ber(&response, &mut []).unwrap().validate(&request()).err(),
        Some(TSPError::CMS(CMSError::NotSignedData))
    );
    assert_eq!(
        TimeStampToken::from_ber(&not_signed, &mut []).err(),
        Some(TSPError::CMS(CMSError::NotSignedData))
    );
}

fn good_parts<'a>(content: &'a [u8], attributes: Option<Vec<Vec<u8>>>) -> Handmade<'a> {
    Handmade {
        e_content_type: tsp_oid::ID_CT_TST_INFO,
        content: Some(content),
        attributes,
        signers: 1,
    }
}

#[test]
fn validation_does_not_stand_in_for_verification() {
    // A token whose signature is broken still answers the request; `verify` is what
    // refuses it.
    let tsa = tsa();
    let mut token = token::<SHA256>(&tsa, &answer(), false);
    let last = token.len() - 1;
    token[last] ^= 1;
    let response = granted(&token);
    let token = TimeStampResp::from_ber(&response, &mut []).unwrap().validate(&request()).unwrap();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    assert!(matches!(token.verify(&tsa.certificate, &provider), Err(TSPError::Signature(_))));
}

/// An OCTET STRING in two segments of a constructed one, its content unchanged.
fn in_segments(octets: &[u8]) -> Vec<u8> {
    let header = if octets[1] < 0x80 { 2 } else { 2 + usize::from(octets[1] & 0x7F) };
    let (front, back) = octets[header..].split_at((octets.len() - header) / 2);
    let piece = |tag: u8, content: &[u8]| {
        let len = u16::try_from(content.len()).unwrap().to_be_bytes();
        [&[tag, 0x82, len[0], len[1]][..], content].concat()
    };
    piece(0x24, &[piece(0x04, front), piece(0x04, back)].concat())
}

/// A token whose `TSTInfo` is in segments needs the scratch, and a `Vec` is made the length
/// for it: the token and a response carrying it read as the DER ones do.
#[test]
fn a_token_with_a_string_in_segments_is_read_into_a_vec() {
    let tsa = tsa();
    let request = request();
    let der = token::<SHA256>(&tsa, &answer(), false);
    // The content of the ContentInfo, the SignedData, its encapContentInfo, the eContent.
    let segmented = ber_common::replace_member(&der, &[1, 0, 2, 1, 0], &in_segments);
    assert_ne!(segmented, der);
    let whole = TimeStampToken::from_ber(&der, &mut []).unwrap();

    assert!(TimeStampToken::from_ber(&segmented, &mut []).is_err());
    let mut scratch = vec![0xA5u8; 3];
    let read = TimeStampToken::from_ber_vec_backed(&segmented, &mut scratch).unwrap();
    assert_eq!(read.tst_info(), whole.tst_info());
    read.verify_by_certificate(&tsa.certificate).unwrap();

    let response = granted(&segmented);
    assert!(TimeStampResp::from_ber(&response, &mut []).is_err());
    let mut scratch = Vec::new();
    let read = TimeStampResp::from_ber_vec_backed(&response, &mut scratch).unwrap();
    assert_eq!(read.validate(&request).unwrap().tst_info(), whole.tst_info());
    // One that needs no scratch is read where it is, the `Vec` made the length all the same.
    let response = granted(&der);
    let mut scratch = Vec::new();
    TimeStampResp::from_ber_vec_backed(&response, &mut scratch)
        .unwrap()
        .validate(&request)
        .unwrap();
    assert_eq!(scratch.len(), bouncycastle_pkix::asn1::definite_len(response.len()));
}

/// A request is DER, and one in BER is read under a configuration that allows it.
#[test]
fn a_request_in_ber_is_read_under_a_configuration_that_allows_it() {
    let request = request();
    let mut der = [0u8; 256];
    let len = request.encode_out(&mut der).unwrap();
    let ber = ber_common::ber_of(&der[..len]);
    assert_ne!(ber, der[..len]);
    assert!(TimeStampReq::from_der(&ber).is_err());
    assert_eq!(TimeStampReq::from_ber_with(&ber, &Config::BER).unwrap(), request);
    assert!(TimeStampReq::from_ber_with(&ber, &Config::DER).is_err());
    assert_eq!(TimeStampReq::from_ber_with(&der[..len], &Config::DER).unwrap(), request);
}
