//! The request, response and `TSTInfo` encodings (RFC 3161 Sections 2.4.1 and 2.4.2): the
//! requests OpenSSL wrote are rebuilt octet for octet, values round trip, and what the
//! syntax does not allow is refused.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

#[path = "tsp_common/mod.rs"]
mod common;

use bouncycastle_pkix::asn1::{
    ErrorKind, GeneralizedTime, Int, Null, OID, OctetString, UTF8String, ValueError, oid,
};
use bouncycastle_pkix::operator::oid::{ID_SHA256, ID_SHA384};
use bouncycastle_pkix::tsp::{
    Accuracy, MessageImprint, PKIFailureInfo, PKIFreeText, PKIStatus, PKIStatusInfo, TSPError,
    TSTInfo, TimeStampReq, TimeStampResp, time_stamp_resp, time_stamp_resp_out,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use common::{POLICY, gen_time, hex, seq, tlv};

fn asn1_kind(error: TSPError) -> ErrorKind {
    match error {
        TSPError::ASN1(e) => e.kind().clone(),
        other => panic!("not an ASN.1 error: {other:?}"),
    }
}

/// OpenSSL writes the hash algorithm with NULL parameters.
fn imprint_with_null<'a>(algorithm: OID<'a>, digest: &'a [u8]) -> MessageImprint<'a> {
    MessageImprint {
        hash_algorithm: AlgorithmIdentifier {
            algorithm,
            parameters: Some(AlgorithmParameters::Null(Null)),
        },
        hashed_message: OctetString::new(digest),
    }
}

#[test]
fn openssl_requests_are_read_and_rebuilt() {
    // QUERY_1: a nonce and certReq.
    let query = hex(common::QUERY_1);
    let request = TimeStampReq::from_der(&query).unwrap();
    assert_eq!(request.version, 1);
    assert_eq!(request.message_imprint.hash_algorithm.algorithm, ID_SHA256);
    assert_eq!(request.message_imprint.hashed_message.as_bytes().len(), 32);
    assert_eq!(request.req_policy, None);
    assert!(request.cert_req);
    assert!(request.extensions.is_none());
    let nonce = request.nonce.clone().unwrap();
    let digest = request.message_imprint.hashed_message.as_bytes();
    let rebuilt = TimeStampReq::new(imprint_with_null(ID_SHA256, digest))
        .with_nonce(nonce)
        .with_cert_req(true);
    assert_eq!(rebuilt, request);
    let mut out = [0xFFu8; 128];
    let len = rebuilt.encode_out(&mut out).unwrap();
    assert_eq!(&out[..len], query);
    assert!(out[len..].iter().all(|&b| b == 0));

    // QUERY_2: a policy, no nonce, certReq absent.
    let query = hex(common::QUERY_2);
    let request = TimeStampReq::from_der(&query).unwrap();
    assert_eq!(request.req_policy, Some(POLICY));
    assert_eq!(request.nonce, None);
    assert!(!request.cert_req);
    let digest = request.message_imprint.hashed_message.as_bytes();
    let rebuilt = TimeStampReq::new(imprint_with_null(ID_SHA384, digest)).with_policy(POLICY);
    let len = rebuilt.encode_out(&mut out).unwrap();
    assert_eq!(&out[..len], query);
}

#[test]
fn a_new_request_is_version_1_with_absent_parameters() {
    let digest = [0x5A; 32];
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest));
    let mut out = [0u8; 64];
    let len = request.encode_out(&mut out).unwrap();
    // SEQUENCE { INTEGER 1, SEQUENCE { SEQUENCE { OID sha256 }, OCTET STRING } }
    let expected = seq(&[
        &tlv(0x02, &[1]),
        &seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())]), &tlv(0x04, &digest)]),
    ]);
    assert_eq!(&out[..len], expected);
    assert_eq!(TimeStampReq::from_der(&expected).unwrap(), request);
}

#[test]
fn a_request_buffer_too_small_is_refused_and_left_zeroed() {
    let digest = [0x5A; 32];
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest));
    let mut out = [0xFFu8; 53];
    let kind = asn1_kind(request.encode_out(&mut out).unwrap_err());
    assert_eq!(kind, ErrorKind::InsufficientSize { required: 54 });
    assert_eq!(out, [0u8; 53]);
    let mut out = [0xFFu8; 54];
    assert_eq!(request.encode_out(&mut out).unwrap(), 54);
}

#[test]
fn a_request_with_trailing_bytes_or_an_encoded_default_is_refused() {
    let mut query = hex(common::QUERY_2);
    query.push(0);
    assert!(matches!(TimeStampReq::from_der(&query), Err(TSPError::ASN1(_))));

    // certReq FALSE written out is not DER.
    let digest = [0x5A; 32];
    let imprint = seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())]), &tlv(0x04, &digest)]);
    let encoded_default = seq(&[&tlv(0x02, &[1]), &imprint, &tlv(0x01, &[0x00])]);
    assert!(matches!(TimeStampReq::from_der(&encoded_default), Err(TSPError::ASN1(_))));
    let cert_req = seq(&[&tlv(0x02, &[1]), &imprint, &tlv(0x01, &[0xFF])]);
    assert!(TimeStampReq::from_der(&cert_req).unwrap().cert_req);
}

#[test]
fn an_imprint_matches_on_the_algorithm_and_the_hash_only() {
    let digest = [0x11; 32];
    let plain = MessageImprint::new(ID_SHA256, &digest);
    let with_null = imprint_with_null(ID_SHA256, &digest);
    assert_ne!(plain, with_null);
    for imprint in [&plain, &with_null] {
        assert!(imprint.matches(&ID_SHA256, &digest));
        assert!(!imprint.matches(&ID_SHA384, &digest));
        assert!(!imprint.matches(&ID_SHA256, &[0x12; 32]));
        assert!(!imprint.matches(&ID_SHA256, &digest[..31]));
    }
}

fn info<'a>(digest: &'a [u8]) -> TSTInfo<'a> {
    TSTInfo::new(
        POLICY,
        MessageImprint::new(ID_SHA256, digest),
        Int::new(&[0x01, 0x00]).unwrap(),
        gen_time(),
    )
}

#[test]
fn a_tst_info_round_trips_with_and_without_its_optional_fields() {
    let digest = [0x22; 32];
    let plain = info(&digest);
    assert_eq!(plain.version, 1);
    assert_eq!((plain.accuracy, plain.ordering, &plain.nonce), (None, false, &None));
    let mut out = [0xFFu8; 256];
    let len = plain.encode_out(&mut out).unwrap();
    // version, policy, imprint, serial number, genTime and nothing else.
    let expected = seq(&[
        &tlv(0x02, &[1]),
        &tlv(0x06, POLICY.as_bytes()),
        &seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())]), &tlv(0x04, &digest)]),
        &tlv(0x02, &[0x01, 0x00]),
        &tlv(0x18, b"20261211093000Z"),
    ]);
    assert_eq!(&out[..len], expected);
    assert!(out[len..].iter().all(|&b| b == 0));
    assert_eq!(TSTInfo::from_der(&expected).unwrap(), plain);

    let mut full = info(&digest).with_accuracy(Accuracy {
        seconds: Some(1),
        millis: Some(500),
        micros: Some(999),
    });
    full.ordering = true;
    full.nonce = Some(Int::new(&[0x7F, 0x01]).unwrap());
    full.gen_time = GeneralizedTime::new(2026, 12, 11, 9, 30, 0, 250_000_000).unwrap();
    let len = full.encode_out(&mut out).unwrap();
    let read = TSTInfo::from_der(&out[..len]).unwrap();
    assert_eq!(read, full);
    assert_ne!(read, plain);
    let accuracy = seq(&[&tlv(0x02, &[1]), &tlv(0x80, &[0x01, 0xF4]), &tlv(0x81, &[0x03, 0xE7])]);
    let tail = [accuracy, tlv(0x01, &[0xFF]), tlv(0x02, &[0x7F, 0x01])].concat();
    assert!(out[..len].ends_with(&tail));
    assert!(out[..len].windows(19).any(|w| w == b"20261211093000.25Z\x30"));

    let mut small = [0xFFu8; 16];
    let kind = asn1_kind(plain.encode_out(&mut small).unwrap_err());
    assert!(matches!(kind, ErrorKind::InsufficientSize { .. }));
    assert_eq!(small, [0u8; 16]);
    assert!(matches!(TSTInfo::from_der(&expected[..expected.len() - 1]), Err(TSPError::ASN1(_))));
}

#[test]
fn an_accuracy_outside_1_to_999_is_refused() {
    for (millis, ok) in [(0u16, false), (1, true), (999, true), (1000, false)] {
        let mut out = [0u8; 256];
        let digest = [0x22; 32];
        let by_millis =
            info(&digest).with_accuracy(Accuracy { millis: Some(millis), ..Accuracy::default() });
        assert_eq!(by_millis.encode_out(&mut out).is_ok(), ok, "millis {millis}");
        let by_micros =
            info(&digest).with_accuracy(Accuracy { micros: Some(millis), ..Accuracy::default() });
        assert_eq!(by_micros.encode_out(&mut out).is_ok(), ok, "micros {millis}");
    }
    // The same on decoding: millis [0] 1000.
    let digest = [0x22; 32];
    let with_accuracy = |accuracy: &[u8]| {
        seq(&[
            &tlv(0x02, &[1]),
            &tlv(0x06, POLICY.as_bytes()),
            &seq(&[&seq(&[&tlv(0x06, ID_SHA256.as_bytes())]), &tlv(0x04, &digest)]),
            &tlv(0x02, &[0x01]),
            &tlv(0x18, b"20261211093000Z"),
            &tlv(0x30, accuracy),
        ])
    };
    let kind = asn1_kind(TSTInfo::from_der(&with_accuracy(&tlv(0x80, &[0x03, 0xE8]))).unwrap_err());
    assert_eq!(kind, ErrorKind::ConstraintViolated);
    let encoded = with_accuracy(&tlv(0x81, &[0x03, 0xE7]));
    let read = TSTInfo::from_der(&encoded).unwrap();
    assert_eq!(read.accuracy, Some(Accuracy { seconds: None, millis: None, micros: Some(999) }));
    // An empty Accuracy is every field zero.
    let encoded = with_accuracy(&[]);
    let read = TSTInfo::from_der(&encoded).unwrap();
    assert_eq!(read.accuracy, Some(Accuracy::default()));
}

#[test]
fn for_request_copies_the_imprint_and_nonce_and_holds_the_policy() {
    let digest = [0x33; 48];
    let serial = || Int::new(&[0x05]).unwrap();
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA384, &digest));
    let built = TSTInfo::for_request(&request, POLICY, serial(), gen_time()).unwrap();
    assert_eq!(built.message_imprint, request.message_imprint);
    assert_eq!(built.nonce, None);
    assert_eq!((built.policy.clone(), built.serial_number.clone()), (POLICY, serial()));
    assert_eq!(built.gen_time, gen_time());

    let nonce = Int::new(&[0x40, 0x02]).unwrap();
    let request = request.with_nonce(nonce.clone()).with_policy(POLICY);
    let built = TSTInfo::for_request(&request, POLICY, serial(), gen_time()).unwrap();
    assert_eq!(built.nonce, Some(nonce));

    let other = request.with_policy(oid!("1.2.3.4"));
    assert_eq!(
        TSTInfo::for_request(&other, POLICY, serial(), gen_time()),
        Err(TSPError::PolicyMismatch)
    );
}

#[test]
fn check_imprint_compares_the_callers_digest() {
    let digest = [0x44; 32];
    let built = info(&digest);
    assert_eq!(built.check_imprint(&ID_SHA256, &digest), Ok(()));
    assert_eq!(built.check_imprint(&ID_SHA384, &digest), Err(TSPError::MessageImprintMismatch));
    assert_eq!(built.check_imprint(&ID_SHA256, &[0x45; 32]), Err(TSPError::MessageImprintMismatch));
}

#[test]
fn failure_bits_are_the_eight_named_ones() {
    let named: [(u32, usize); 8] = [
        (PKIFailureInfo::badAlg, 0),
        (PKIFailureInfo::badRequest, 2),
        (PKIFailureInfo::badDataFormat, 5),
        (PKIFailureInfo::timeNotAvailable, 14),
        (PKIFailureInfo::unacceptedPolicy, 15),
        (PKIFailureInfo::unacceptedExtension, 16),
        (PKIFailureInfo::addInfoNotAvailable, 17),
        (PKIFailureInfo::systemFailure, 25),
    ];
    let mut all = 0;
    for (mask, bit) in named {
        assert_eq!(mask, 1 << bit);
        all |= mask;
        let mut scratch = [0u8; 8];
        let info = PKIFailureInfo::from_bits(mask, &mut scratch).unwrap();
        assert!(info.0.is_set(bit));
        assert_eq!(info.bits(), mask);
        assert!(info.has(mask));
        assert_eq!(info.has(PKIFailureInfo::badAlg), bit == 0);
    }
    assert_eq!(PKIFailureInfo::ALL, all);
    let mut scratch = [0u8; 8];
    let both = PKIFailureInfo::badAlg | PKIFailureInfo::systemFailure;
    let info = PKIFailureInfo::from_bits(both, &mut scratch).unwrap();
    assert_eq!(info.bits(), both);
    assert!(info.has(both) && info.has(PKIFailureInfo::systemFailure));
    assert!(!info.has(both | PKIFailureInfo::badRequest));

    // Bit 1, and bit 26, are not PKIFailureInfo's.
    for undefined in [1u32 << 1, 1 << 26, PKIFailureInfo::badAlg | 1 << 3] {
        let mut scratch = [0u8; 8];
        assert!(matches!(
            PKIFailureInfo::from_bits(undefined, &mut scratch),
            Err(TSPError::InvalidForCreation(_))
        ));
    }
}

/// A rejection `TimeStampResp` with the given status and failInfo BIT STRING contents.
fn rejection(status: u8, fail_info: &[u8]) -> Vec<u8> {
    seq(&[&seq(&[&tlv(0x02, &[status]), &tlv(0x03, fail_info)])])
}

#[test]
fn the_openssl_rejection_is_read_and_rebuilt() {
    let reply = hex(common::RESPONSE_4);
    let response = TimeStampResp::from_ber(&reply, &mut []).unwrap();
    assert_eq!(response.status.status, PKIStatus::rejection);
    assert!(!response.status.status.is_granted());
    assert!(response.time_stamp_token.is_none());
    let fail_info = response.status.fail_info.as_ref().unwrap();
    assert_eq!(fail_info.bits(), PKIFailureInfo::unacceptedPolicy);
    let text: Vec<_> =
        response.status.status_string.as_ref().unwrap().iter().map(|s| s.unwrap()).collect();
    assert_eq!(text, [UTF8String::new("Requested policy is not supported.")]);

    let mut scratch = [0u8; 8];
    let strings = [UTF8String::new("Requested policy is not supported.")];
    let status = PKIStatusInfo::rejection(
        PKIFailureInfo::from_bits(PKIFailureInfo::unacceptedPolicy, &mut scratch).unwrap(),
    )
    .with_status_string(PKIFreeText::from_slice(&strings));
    let mut out = [0xFFu8; 64];
    let len = time_stamp_resp_out(&status, None, &mut out).unwrap();
    assert_eq!(&out[..len], reply);
    assert_eq!(time_stamp_resp(&status, None).unwrap(), reply);
    assert!(matches!(
        time_stamp_resp(&status, Some(&[0x30, 0x00])),
        Err(TSPError::InvalidForCreation(_))
    ));
    assert!(out[len..].iter().all(|&b| b == 0));
}

#[test]
fn a_status_or_failure_the_rfc_does_not_define_is_refused() {
    for status in 0..=5u8 {
        let encoded = rejection(status, &[7, 0x80]);
        let response = TimeStampResp::from_ber(&encoded, &mut []).unwrap();
        assert_eq!(response.status.status as u8, status);
        assert_eq!(response.status.status.is_granted(), status < 2);
    }
    let kind = asn1_kind(TimeStampResp::from_ber(&rejection(6, &[7, 0x80]), &mut []).unwrap_err());
    assert_eq!(kind, ErrorKind::InvalidValue(ValueError::IntegerOutOfRange));

    // badAlg (0) and badRequest (2) are defined; bit 1 is not, nor is bit 26.
    let encoded = rejection(2, &[5, 0xA0]);
    let read = TimeStampResp::from_ber(&encoded, &mut []).unwrap();
    assert_eq!(
        read.status.fail_info.unwrap().bits(),
        PKIFailureInfo::badAlg | PKIFailureInfo::badRequest
    );
    for undefined in [&[6u8, 0x40][..], &[5, 0, 0, 0, 0x20], &[7, 0, 0, 0, 0, 0x80]] {
        let kind =
            asn1_kind(TimeStampResp::from_ber(&rejection(2, undefined), &mut []).unwrap_err());
        assert_eq!(kind, ErrorKind::ConstraintViolated, "{undefined:02X?}");
    }
    // systemFailure (25) is the last.
    let encoded = rejection(2, &[6, 0, 0, 0, 0x40]);
    let read = TimeStampResp::from_ber(&encoded, &mut []).unwrap();
    assert_eq!(read.status.fail_info.unwrap().bits(), PKIFailureInfo::systemFailure);
    // An empty PKIFreeText is not SIZE (1..MAX).
    let empty_text = seq(&[&seq(&[&tlv(0x02, &[2]), &tlv(0x30, &[])])]);
    assert!(matches!(TimeStampResp::from_ber(&empty_text, &mut []), Err(TSPError::ASN1(_))));
}

#[test]
fn a_response_has_a_token_exactly_when_granted() {
    let mut out = [0xFFu8; 64];
    let token = seq(&[&tlv(0x06, &[0x2A, 0x03])]);
    let refused = Err(TSPError::InvalidForCreation(
        "a TimeStampResp has a token exactly when its status is granted",
    ));
    assert_eq!(time_stamp_resp_out(&PKIStatusInfo::granted(), None, &mut out), refused);
    assert_eq!(out, [0u8; 64]);
    let mut scratch = [0u8; 8];
    let rejection = PKIStatusInfo::rejection(
        PKIFailureInfo::from_bits(PKIFailureInfo::badAlg, &mut scratch).unwrap(),
    );
    assert_eq!(time_stamp_resp_out(&rejection, Some(&token), &mut out), refused);
    let mut with_mods = PKIStatusInfo::granted();
    with_mods.status = PKIStatus::grantedWithMods;
    assert_eq!(time_stamp_resp_out(&with_mods, None, &mut out), refused);

    // The token is copied as given, after the status.
    let len = time_stamp_resp_out(&with_mods, Some(&token), &mut out).unwrap();
    assert_eq!(&out[..len], seq(&[&seq(&[&tlv(0x02, &[1])]), &token]));
    let len = time_stamp_resp_out(&rejection, None, &mut out).unwrap();
    assert_eq!(&out[..len], seq(&[&seq(&[&tlv(0x02, &[2]), &tlv(0x03, &[7, 0x80])])]));
    let mut small = [0xFFu8; 10];
    let kind = asn1_kind(time_stamp_resp_out(&rejection, None, &mut small).unwrap_err());
    assert_eq!(kind, ErrorKind::InsufficientSize { required: 11 });
    assert_eq!(small, [0u8; 10]);
}
