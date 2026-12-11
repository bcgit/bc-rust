//! What `TimeStampResp::validate` holds a response to (RFC 3161 Section 2.4.2), one refusal
//! at a time, over tokens a TSA made here signs.

#[path = "tsp_common/mod.rs"]
mod common;

use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::asn1::{Int, oid};
use bouncycastle_pkix::cms::{CmsError, oid as cms_oid};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA384};
use bouncycastle_pkix::tsp::{
    MessageImprint, PKIFailureInfo, PKIStatus, PKIStatusInfo, TSTInfo, TimeStampReq, TimeStampResp,
    TimeStampToken, TspError, oid as tsp_oid, time_stamp_resp_out,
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
fn validated(tsa: &Tsa, request: &TimeStampReq<'_>, info: &TSTInfo<'_>) -> Result<(), TspError> {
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
        assert_eq!(response.validate(&request()).err(), Some(TspError::NotGranted(status)));
    }
    let response = common::hex(common::RESPONSE_4);
    let response = TimeStampResp::from_ber(&response, &mut []).unwrap();
    assert_eq!(
        response.validate(&request()).err(),
        Some(TspError::NotGranted(PKIStatus::rejection))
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
        assert_eq!(response.validate(&request()).err(), Some(TspError::MissingToken));
    }
    for status in 2..=5u8 {
        let response = seq(&[&seq(&[&tlv(0x02, &[status])]), &token]);
        let response = TimeStampResp::from_ber(&response, &mut []).unwrap();
        assert_eq!(response.validate(&request()).err(), Some(TspError::UnexpectedToken));
    }
}

#[test]
fn another_imprint_is_refused() {
    let tsa = tsa();
    let mut other_hash = answer();
    let other = [0x6C; 32];
    other_hash.message_imprint = MessageImprint::new(ID_SHA256, &other);
    assert_eq!(validated(&tsa, &request(), &other_hash), Err(TspError::MessageImprintMismatch));
    let mut other_algorithm = answer();
    other_algorithm.message_imprint = MessageImprint::new(ID_SHA384, &DIGEST);
    assert_eq!(
        validated(&tsa, &request(), &other_algorithm),
        Err(TspError::MessageImprintMismatch)
    );
}

#[test]
fn a_nonce_sent_must_come_back_the_same() {
    let tsa = tsa();
    let mut absent = answer();
    absent.nonce = None;
    assert_eq!(validated(&tsa, &request(), &absent), Err(TspError::NonceMismatch));
    let mut other = answer();
    other.nonce = Some(Int::new(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x49]).unwrap());
    assert_eq!(validated(&tsa, &request(), &other), Err(TspError::NonceMismatch));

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
    assert_eq!(validated(&tsa, &request(), &other), Err(TspError::PolicyMismatch));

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
    assert_eq!(refusal(&data), Some(TspError::NotTimeStampToken));
    // No content.
    let detached = Handmade { content: None, ..good_parts(content, attributes()) };
    assert_eq!(refusal(&detached), Some(TspError::Cms(CmsError::NoEncapsulatedContent)));
    // Two signers, and none.
    let two = Handmade { signers: 2, ..good_parts(content, attributes()) };
    assert_eq!(refusal(&two), Some(TspError::SignerCount));
    let none = Handmade { signers: 0, ..good_parts(content, attributes()) };
    assert_eq!(refusal(&none), Some(TspError::SignerCount));
    // Content that is not a TSTInfo, or is one and more.
    let not_info = Handmade { content: Some(&[0x30, 0x00]), ..good_parts(content, attributes()) };
    assert!(matches!(refusal(&not_info), Some(TspError::Asn1(_))));
    let mut trailing = content.to_vec();
    trailing.push(0x00);
    let trailing = Handmade { content: Some(&trailing), ..good_parts(content, attributes()) };
    assert!(matches!(refusal(&trailing), Some(TspError::Asn1(_))));
    // A TSTInfo of another version.
    let mut version_2 = answer();
    version_2.version = 2;
    let len = version_2.encode_out(&mut encoded).unwrap();
    let version_2 = Handmade { content: Some(&encoded[..len]), ..good_parts(&[], attributes()) };
    assert_eq!(refusal(&version_2), Some(TspError::UnsupportedVersion));

    // A ContentInfo that is not signed-data.
    let not_signed = seq(&[&common::oid(&cms_oid::ID_DATA), &tlv(0xA0, &tlv(0x04, b"x"))]);
    let response = granted(&not_signed);
    assert_eq!(
        TimeStampResp::from_ber(&response, &mut []).unwrap().validate(&request()).err(),
        Some(TspError::Cms(CmsError::NotSignedData))
    );
    assert_eq!(
        TimeStampToken::from_ber(&not_signed, &mut []).err(),
        Some(TspError::Cms(CmsError::NotSignedData))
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
    assert!(matches!(token.verify(&tsa.certificate, &provider), Err(TspError::Signature(_))));
}
