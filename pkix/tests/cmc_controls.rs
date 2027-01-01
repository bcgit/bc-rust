//! CMC's controls: how they are found in a message and in a certification request, what their
//! references lead to, what a status may say, and what is refused.

#[path = "ber_common/mod.rs"]
mod ber_common;
mod cmc_common;

use bouncycastle_pkix::asn1::{
    Any, Asn1, Class, Config, Encode, Error, ErrorKind, GeneralizedTime, Int, Null, OID,
    OctetString, SequenceOf, SetOf, Tag, UTF8String, ValueError, decode_from_slice,
    encode_to_slice, oid as new_oid,
};
use bouncycastle_pkix::cmc::*;
use bouncycastle_pkix::cms::ContentInfo;
use bouncycastle_pkix::crmf::{AttributeTypeAndValue, CertReqMsg, Controls, ControlsBuilder};
use bouncycastle_pkix::pkcs::CertificationRequest;
use bouncycastle_pkix::x509::{Attribute, CRLReason, Name};

use cmc_common::{CERT_REQ_MSG, PKCS10, from_hex};

const OTHER: OID<'static> = new_oid!("1.3.6.1.4.1.22554.999.1");

fn octets(octets: &[u8]) -> OctetString<'_> {
    OctetString::new(octets)
}

fn encoded<T: Encode>(value: &T) -> Vec<u8> {
    let mut out = vec![0u8; 4096];
    encode_to_slice(value, &mut out).unwrap().to_vec()
}

/// The control `attr_type`, numbered 7, with `values` as they are encoded.
fn control_of(attr_type: OID<'_>, values: &[&[u8]]) -> Vec<u8> {
    let values: Vec<Any<'_>> = values.iter().map(|v| Any::from_der(v).unwrap()).collect();
    encoded(&TaggedAttribute {
        body_part_id: BodyPartID(7),
        attr_type,
        attr_values: SetOf::from_slice(&values),
    })
}

/// Requests of these controls, and responses.
fn messages(controls: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let controls: Vec<TaggedAttribute<'_>> =
        controls.iter().map(|c| decode_from_slice(c, &Config::DER).unwrap()).collect();
    let (mut request, mut response) = (vec![0u8; 4096], vec![0u8; 4096]);
    let (mut data, mut answer) =
        (PKIDataBuilder::new(&mut request), PKIResponseBuilder::new(&mut response));
    for (i, control) in controls.iter().enumerate() {
        let control = TaggedAttribute {
            body_part_id: BodyPartID(control.body_part_id.0 + i as u32),
            ..control.clone()
        };
        data.add_tagged_attribute(&control).unwrap();
        answer.add_tagged_attribute(&control).unwrap();
    }
    (data.finish().unwrap().to_vec(), answer.finish().unwrap().to_vec())
}

const TRUNCATED_NONCE: &[u8] = &[0x02, 0x01, 0x05];

fn not_a_nonce(offset: u64) -> Error {
    let kind = ErrorKind::UnexpectedTag { expected: Some(Tag::OCTET_STRING), found: Tag::INTEGER };
    Error::new(kind, offset)
}

/// The proofs with SHA-1 are not written: their types do not encode. If one did, both impls
/// would apply to it and this would not compile.
const _: () = {
    trait NotEncode<A> {
        fn check() {}
    }
    struct Encodes;
    impl<T> NotEncode<()> for T {}
    impl<T: Encode> NotEncode<Encodes> for T {}
    let _: [fn(); 2] = [
        <IdentityProof<'static> as NotEncode<_>>::check,
        <PopLinkWitness<'static> as NotEncode<_>>::check,
    ];
};

/// Each type has the identifier of its own name: several have one syntax, and would read one
/// another's.
#[test]
fn each_type_has_its_identifier() {
    macro_rules! last_arcs {
        ($($control:ident $arc:literal)*) => { [$((<$control>::ATTR_TYPE, $arc)),*] };
    }
    let types = last_arcs!(
        CMCStatusInfo 1 Identification 2 IdentityProof 3 DataReturn 4 TransactionId 5
        SenderNonce 6 RecipientNonce 7 AddExtensions 8 EncryptedPOP 9 DecryptedPOP 10
        LraPopWitness 11 GetCert 15 GetCRL 16 RevokeRequest 17 RegInfo 18 ResponseInfo 19
        QueryPending 21 PopLinkRandom 22 PopLinkWitness 23 CMCCertId 24 CMCStatusInfoV2 25
        PublishTrustAnchors 26 AuthPublish 27 BatchRequests 28 BatchResponses 29
        CMCPublicationInfo 30 ModCertTemplate 31 ControlsProcessed 32 PopLinkWitnessV2 33
        IdentityProofV2 34 RaIdentityWitness 35 ChangeSubjectName 36 ResponseBody 37);
    assert_eq!(types.len(), 33);
    for (attr_type, arc) in types {
        assert_eq!(attr_type.to_string(), format!("1.3.6.1.5.5.7.7.{arc}"));
    }
}

#[test]
fn a_control_is_found_by_its_type() {
    let nonce = encoded(&octets(b"nonce"));
    let (request, response) = messages(&[
        control_of(OTHER, &[&[0x05, 0x00]]),
        control_of(oid::ID_CMC_SENDER_NONCE, &[&nonce]),
        control_of(oid::ID_CMC_DATA_RETURN, &[&nonce]),
        control_of(oid::ID_CMC_DATA_RETURN, &[&[0x04, 0x00]]),
    ]);
    let request = PKIData::from_der(&request).unwrap();
    let response = PKIResponse::from_der(&response).unwrap();
    let found = Some(SenderNonce(octets(b"nonce")));
    assert_eq!(request.control::<SenderNonce>(), Ok(found.clone()));
    assert_eq!(response.control::<SenderNonce>(), Ok(found));
    assert_eq!(request.control::<RecipientNonce>(), Ok(None));
    assert_eq!(response.control::<RecipientNonce>(), Ok(None));

    let repeated = Err(CMCError::RepeatedControl(BodyPartID(10)));
    assert_eq!(request.control::<DataReturn>(), repeated);
    assert_eq!(response.control::<DataReturn>(), repeated);
    let all =
        [(BodyPartID(9), DataReturn(octets(b"nonce"))), (BodyPartID(10), DataReturn(octets(b"")))];
    assert_eq!(request.controls::<DataReturn>().unwrap().collect::<Vec<_>>(), all);
    assert_eq!(response.controls::<DataReturn>().unwrap().collect::<Vec<_>>(), all);
    assert_eq!(request.controls::<QueryPending>().unwrap().count(), 0);

    // One that no type is for is there to be seen, with its number and its octets.
    let unknown = request.control_sequence.iter().next().unwrap().unwrap();
    assert_eq!(unknown.value::<SenderNonce>(), Ok(None));
    assert_eq!((unknown.body_part_id, unknown.attr_type), (BodyPartID(7), OTHER));
    assert_eq!(unknown.attr_values.iter().next().unwrap().unwrap().raw(), [0x05, 0x00]);
}

#[test]
fn a_control_without_one_good_value_is_refused_by_its_number() {
    let (first, second) = (encoded(&octets(&[1])), encoded(&octets(&[2])));
    let nonce = oid::ID_CMC_SENDER_NONCE;
    for (values, refusal) in [
        (&[][..], CMCError::ControlValueCount(BodyPartID(7))),
        (&[&first[..], &second], CMCError::ControlValueCount(BodyPartID(7))),
        // The value is at the same place in both: after three headers, a number and a type.
        (&[TRUNCATED_NONCE], CMCError::InvalidControlValue(BodyPartID(7), not_a_nonce(21))),
    ] {
        let good = control_of(nonce.clone(), &[&first]);
        let bad = control_of(nonce.clone(), values);
        // The bad one is an error also where it is the last: the good one is then not given.
        let (last, _) = messages(&[good.clone(), bad.clone()]);
        let last = PKIData::from_der(&last).unwrap();
        let refused = last.controls::<SenderNonce>().map(|all| all.count()).unwrap_err();
        assert_eq!(refused.body_part_id(), Some(BodyPartID(8)));
        let (request, response) = messages(&[bad.clone(), good]);
        // The message is read, and its other controls are.
        let request = PKIData::from_der(&request).unwrap();
        let response = PKIResponse::from_der(&response).unwrap();
        let refused = request.controls::<SenderNonce>().map(|all| all.count());
        assert_eq!(refused.unwrap_err(), refusal);
        let refused = response.controls::<SenderNonce>().map(|all| all.count());
        assert_eq!(refused, Err(refusal));
        // That it is there twice comes before what is wrong with the first.
        let repeated = Err(CMCError::RepeatedControl(BodyPartID(8)));
        assert_eq!(request.control::<SenderNonce>(), repeated);

        let (alone, _) = messages(&[bad]);
        let alone = PKIData::from_der(&alone).unwrap();
        let control = alone.control_sequence.iter().next().unwrap().unwrap();
        let refusal = alone.control::<SenderNonce>().unwrap_err();
        assert_eq!(control.value::<SenderNonce>(), Err(refusal));
    }
}

/// "MUST NOT appear in the control sequence of a PKIResponse", and "of a PKIData".
#[test]
fn a_control_is_refused_where_it_may_not_be() {
    let path = [BodyPartID(1)];
    let path = encoded(&BodyPartPath::from_slice(&path));
    let (request, response) = messages(&[
        control_of(oid::ID_CMC_RA_IDENTITY_WITNESS, &[&path]),
        control_of(oid::ID_CMC_RESPONSE_BODY, &[&path]),
        control_of(oid::ID_CMC_POP_LINK_WITNESS, &[&[0x04, 0x00]]),
    ]);
    let request = PKIData::from_der(&request).unwrap();
    let response = PKIResponse::from_der(&response).unwrap();
    assert!(request.control::<RaIdentityWitness>().unwrap().is_some());
    assert!(response.control::<ResponseBody>().unwrap().is_some());
    let misplaced = |id| CMCError::MisplacedControl(BodyPartID(id));
    assert_eq!(response.control::<RaIdentityWitness>(), Err(misplaced(7)));
    assert_eq!(request.control::<ResponseBody>(), Err(misplaced(8)));
    assert_eq!(request.controls::<ResponseBody>().map(|all| all.count()), Err(misplaced(8)));
    assert_eq!(response.controls::<RaIdentityWitness>().map(|all| all.count()), Err(misplaced(7)));
    assert_eq!(response.controls::<ResponseBody>().unwrap().count(), 1);
    assert_eq!(request.control::<PopLinkWitness>().unwrap_err(), misplaced(9));
    assert_eq!(response.control::<PopLinkWitness>().unwrap_err(), misplaced(9));
    // Where there is none, none is misplaced.
    assert!(request.control::<ChangeSubjectName>().unwrap().is_none());

    // The builders write none of them, and their state is as it was.
    let ids = [BodyPartID(1)];
    let (witness, body) = (
        RaIdentityWitness(BodyPartPath::from_slice(&ids)),
        ResponseBody(BodyPartPath::from_slice(&ids)),
    );
    let (mut data, mut answer) = ([0u8; 64], [0u8; 64]);
    let mut data = PKIDataBuilder::new(&mut data);
    let mut answer = PKIResponseBuilder::new(&mut answer);
    let refused = |what| Err(CMCError::InvalidForCreation(what));
    assert_eq!(data.add_control(&body), refused("a control of a PKIResponse is not in a PKIData"));
    assert_eq!(
        answer.add_control(&witness),
        refused("a control of a PKIData is not in a PKIResponse")
    );
    let change =
        ChangeSubjectName { subject: Some(Name(SequenceOf::from_slice(&[]))), subject_alt: None };
    let in_request =
        refused("a control that goes in a certification request is not one of a message's");
    assert_eq!(data.add_control(&change), in_request);
    assert_eq!(answer.add_control(&change), in_request);
    assert_eq!(data.add_control(&witness), Ok(BodyPartID(1)));
    assert_eq!(answer.add_control(&body), Ok(BodyPartID(1)));
}

/// A PKCS #10 and a CRMF request, numbered 201, with these attributes or controls.
fn with_requests(controls: &[(OID<'_>, &[&[u8]])], check: impl Fn(&TaggedRequest<'_>)) {
    let values: Vec<Vec<Any<'_>>> = controls
        .iter()
        .map(|(_, values)| values.iter().map(|v| Any::from_der(v).unwrap()).collect())
        .collect();
    let mut attributes: Vec<Attribute<'_>> = controls
        .iter()
        .zip(&values)
        .map(|((id, _), v)| Attribute { r#type: id.clone(), values: SetOf::from_slice(v) })
        .collect();
    attributes.sort_by_key(encoded);
    let pkcs10 = from_hex(PKCS10);
    let mut request = CertificationRequest::from_der(&pkcs10).unwrap();
    request.certification_request_info.value.attributes = SetOf::from_slice(&attributes);
    let request = TaggedCertificationRequest {
        body_part_id: BodyPartID(201),
        certification_request: request,
    };
    let built = TaggedRequest::tcr(request);
    check(&built);
    let der = encoded(&built);
    check(&decode_from_slice::<TaggedRequest<'_>>(&der, &Config::DER).unwrap());

    // A CRMF control has one value.
    if controls.iter().all(|(_, values)| values.len() == 1) {
        let mut scratch = [0u8; 1024];
        let mut builder = ControlsBuilder::new(&mut scratch);
        for (id, values) in controls {
            builder = builder.with_value(id.clone(), &Any::from_der(values[0]).unwrap());
        }
        let crmf = from_hex(CERT_REQ_MSG);
        let mut request = CertReqMsg::from_der(&crmf).unwrap();
        request.cert_req.value.controls = (!controls.is_empty()).then(|| builder.finish().unwrap());
        let built = TaggedRequest::crm(request);
        check(&built);
        let der = encoded(&built);
        check(&decode_from_slice::<TaggedRequest<'_>>(&der, &Config::DER).unwrap());
    }
}

#[test]
fn a_certification_request_has_controls_of_its_own() {
    // ChangeSubjectName { subject CN=a }, by hand from RFC 10002 Section 7.1.
    let change = from_hex("300e300c310a300806035504030c0161");
    let witness = encoded(&octets(&[9; 20]));
    with_requests(
        &[
            (OTHER, &[&[0x05, 0x00]]),
            (oid::ID_CMC_POP_LINK_WITNESS, &[&witness]),
            (oid::ID_CMC_CHANGE_SUBJECT_NAME, &[&change]),
        ],
        |request| {
            let name = request.control::<ChangeSubjectName>().unwrap().unwrap();
            assert_eq!(encoded(&name.subject.unwrap()), change[2..]);
            assert!(name.subject_alt.is_none());
            let witness = request.control::<PopLinkWitness>().unwrap().unwrap();
            assert_eq!(witness.0.as_bytes(), [9; 20]);
            assert!(request.control::<PopLinkWitnessV2>().unwrap().is_none());
        },
    );
    with_requests(&[], |request| {
        assert!(request.control::<PopLinkWitness>().unwrap().is_none());
    });
    let other = OtherRequest {
        body_part_id: BodyPartID(201),
        request_message_type: OTHER,
        request_message_value: Any::from_der(&[0x05, 0x00]).unwrap(),
    };
    assert!(TaggedRequest::orm(other).control::<PopLinkWitness>().unwrap().is_none());
}

#[test]
fn a_certification_requests_controls_are_refused_by_its_number() {
    let id = BodyPartID(201);
    let (one, two) = (encoded(&octets(&[1])), encoded(&octets(&[2])));
    let witness = oid::ID_CMC_POP_LINK_WITNESS;
    with_requests(&[(witness.clone(), &[&one]), (witness.clone(), &[&two])], |request| {
        let refusal = request.control::<PopLinkWitness>().unwrap_err();
        assert_eq!(refusal, CMCError::RepeatedControl(id));
    });
    with_requests(&[(witness.clone(), &[&one, &two])], |request| {
        let refusal = request.control::<PopLinkWitness>().unwrap_err();
        assert_eq!(refusal, CMCError::ControlValueCount(id));
    });
    with_requests(&[(witness, &[TRUNCATED_NONCE])], |request| {
        let refusal = request.control::<PopLinkWitness>().unwrap_err();
        let CMCError::InvalidControlValue(BodyPartID(201), e) = refusal else {
            panic!("{refusal:?}")
        };
        assert_eq!(*e.kind(), *not_a_nonce(0).kind());
    });
    with_requests(&[(oid::ID_CMC_SENDER_NONCE, &[&one])], |request| {
        let refusal = request.control::<SenderNonce>().unwrap_err();
        assert_eq!(refusal, CMCError::MisplacedControl(id));
    });
}

/// What `value` is as a `T`, or the error and its place.
fn value<'a, T: bouncycastle_pkix::asn1::Decode<'a>>(der: &'a [u8]) -> Result<T, (ErrorKind, u64)> {
    decode_from_slice::<T>(der, &Config::DER).map_err(|e| (e.kind().clone(), e.offset()))
}

/// `extendedFailInfo` is read without its `[1]` too, as RFC 5272 has it, and only in the second
/// version of the status.
#[test]
fn an_extended_fail_info_is_read_with_its_tag_and_without() {
    // { failed, { 7 }, extendedFailInfo { 1.2.3.4, INTEGER 5 } }, from bc-java.
    let tagged = from_hex("30120201023003020107a10806032a0304020105");
    let untagged = from_hex("30120201023003020107300806032a0304020105");
    let status: CMCStatusInfoV2<'_> = value(&tagged).unwrap();
    assert_eq!(status.cmc_status, CMCStatus::FAILED);
    assert!(status.body_list.iter().eq([Ok(BodyPartReference::BodyPartID(BodyPartID(7)))]));
    let info = ExtendedFailInfo {
        fail_info_oid: new_oid!("1.2.3.4"),
        fail_info_value: Any::from_der(&[2, 1, 5]).unwrap(),
    };
    assert_eq!(status.other_info, Some(OtherInfoV2::extendedFailInfo(info)));
    assert_eq!(value::<CMCStatusInfoV2<'_>>(&untagged).as_ref(), Ok(&status));
    assert_eq!(encoded(&value::<CMCStatusInfoV2<'_>>(&untagged).unwrap()), tagged);
    let mut bers = [&tagged, &untagged].map(|der| ber_common::ber_of(der));
    for ber in &mut bers {
        let read = decode_from_slice::<CMCStatusInfoV2<'_>>(ber, &Config::BER).unwrap();
        assert_eq!(encoded(&read), tagged);
    }

    // The first version has neither form.
    let unexpected = |expected, found, at| (ErrorKind::UnexpectedTag { expected, found }, at);
    let (octets, oid) = (Some(Tag::OCTET_STRING), Tag::OBJECT_IDENTIFIER);
    assert_eq!(value::<CMCStatusInfo<'_>>(&untagged), Err(unexpected(octets, oid, 12)));
    assert_eq!(value::<CMCStatusInfo<'_>>(&tagged), Err((ErrorKind::TrailingData, 10)));

    // The first member alone says which it is: what follows does not make it the other.
    let pend = "180f32303237303230333034303530365a";
    let oid_and_time = from_hex(&format!("301606032a0304{pend}"));
    let read = value::<OtherInfoV2<'_>>(&oid_and_time);
    assert!(matches!(read, Ok(OtherInfoV2::extendedFailInfo(_))), "{read:?}");
    let more = from_hex("300b06032a0304020105020105");
    assert_eq!(value::<OtherInfoV2<'_>>(&more), Err((ErrorKind::TrailingData, 10)));
    let token_and_integer = from_hex("30060401aa020105");
    let time = Some(Tag::GENERALIZED_TIME);
    assert_eq!(
        value::<OtherInfoV2<'_>>(&token_and_integer),
        Err(unexpected(time, Tag::INTEGER, 5))
    );
    assert_eq!(value::<OtherInfoV2<'_>>(&[0x30, 0]), Err((ErrorKind::Truncated, 2)));
    // Nor is any other tag one of the three.
    let other = Tag::context(2);
    assert_eq!(value::<OtherInfoV2<'_>>(&[0xA2, 0]), Err(unexpected(None, other, 0)));
    assert_eq!(value::<OtherInfoV2<'_>>(&[]), Err((ErrorKind::Truncated, 0)));
}

/// `subjectAlt` is read without its `[1]` too, as RFC 6402 has it, and no value is read as the
/// other of the two names.
#[test]
fn a_subject_alt_is_read_with_its_tag_and_without() {
    // CN=a and the dNSName new.example.org, as the contents of a SEQUENCE.
    const SUBJECT: &str = "300c310a300806035504030c0161";
    const NAMES: &str = "820f6e65772e6578616d706c652e6f7267";
    let (tagged, untagged) = (format!("a111{NAMES}"), format!("3011{NAMES}"));
    let change = |members: &[&str]| {
        let members = members.concat();
        from_hex(&format!("30{:02x}{members}", members.len() / 2))
    };
    for (read, written, has_subject, has_subject_alt) in [
        (change(&[&untagged]), change(&[&tagged]), false, true),
        (change(&[&tagged]), change(&[&tagged]), false, true),
        (change(&[SUBJECT, &untagged]), change(&[SUBJECT, &tagged]), true, true),
        (change(&[SUBJECT, &tagged]), change(&[SUBJECT, &tagged]), true, true),
        (change(&[SUBJECT]), change(&[SUBJECT]), true, false),
        // An empty SEQUENCE is an empty Name, a GeneralNames having one member at least.
        (change(&["3000"]), change(&["3000"]), true, false),
        (change(&["3000", &untagged]), change(&["3000", &tagged]), true, true),
    ] {
        for (encoding, config) in
            [(read.clone(), Config::DER), (ber_common::ber_of(&read), Config::BER)]
        {
            let name = decode_from_slice::<ChangeSubjectName<'_>>(&encoding, &config).unwrap();
            assert_eq!(
                (name.subject.is_some(), name.subject_alt.is_some()),
                (has_subject, has_subject_alt),
                "{}",
                cmc_common::to_hex(&read)
            );
            if let Some(names) = &name.subject_alt {
                assert_eq!(encoded(names), from_hex(&untagged));
            }
            assert_eq!(encoded(&name), written);
        }
    }
    // The one pair held to by bc-java as well.
    assert_eq!(change(&[&untagged]), from_hex("30133011820f6e65772e6578616d706c652e6f7267"));
    assert_eq!(change(&[&tagged]), from_hex("3013a111820f6e65772e6578616d706c652e6f7267"));

    let unexpected = |expected, found, at| (ErrorKind::UnexpectedTag { expected, found }, at);
    let (trailing, empty) = (ErrorKind::TrailingData, ErrorKind::ConstraintViolated);
    for (what, encoding, error) in [
        ("neither", change(&[]), (empty.clone(), 0)),
        ("an empty subjectAlt", change(&["a100"]), (empty.clone(), 2)),
        ("an empty subjectAlt after a subject", change(&[SUBJECT, "a100"]), (empty.clone(), 16)),
        ("an empty one with no tag", change(&[SUBJECT, "3000"]), (empty.clone(), 16)),
        ("two subjects", change(&[SUBJECT, SUBJECT]), (empty, 16)),
        ("two subjectAlts", change(&[&tagged, &tagged]), (trailing.clone(), 21)),
        ("two with no tag", change(&[&untagged, &untagged]), (trailing.clone(), 21)),
        ("one of each", change(&[&untagged, &tagged]), (trailing.clone(), 21)),
        ("one of each, tag first", change(&[&tagged, &untagged]), (trailing.clone(), 21)),
        ("subjectAlt first", change(&[&tagged, SUBJECT]), (trailing.clone(), 21)),
        ("no tag, first", change(&[&untagged, SUBJECT]), (trailing.clone(), 21)),
        ("after both", change(&[SUBJECT, &tagged, &tagged]), (trailing, 35)),
        (
            "another tag",
            change(&["a202820161"]),
            unexpected(Some(Tag::context(1)), Tag::context(2), 2),
        ),
        (
            "another tag after a subject",
            change(&[SUBJECT, "a202820161"]),
            unexpected(Some(Tag::context(1)), Tag::context(2), 16),
        ),
        ("what is neither", change(&["3003020107"]), unexpected(Some(Tag::SET), Tag::INTEGER, 4)),
        (
            "an application tag",
            change(&["30054103820161"]),
            unexpected(Some(Tag::SET), Tag { class: Class::Application, number: 1 }, 4),
        ),
        (
            "a name's SET with no SEQUENCE OF around it",
            change(&["310a300806035504030c0161"]),
            unexpected(Some(Tag::context(1)), Tag::SET, 2),
        ),
    ] {
        assert_eq!(value::<ChangeSubjectName<'_>>(&encoding).unwrap_err(), error, "{what}");
    }
    let neither = ChangeSubjectName { subject: None, subject_alt: None };
    assert!(encode_to_slice(&neither, &mut [0u8; 8]).is_err());
}

/// A control that cannot be read may be any, and none is said to be absent for it.
#[test]
fn a_control_that_does_not_decode_hides_nothing() {
    let nonce = encoded(&octets(&[1]));
    let good = control_of(oid::ID_CMC_SENDER_NONCE, &[&nonce]);
    // Numbered 9, with an INTEGER where the identifier is.
    let bad = from_hex("300802010902012a3100");
    let message = |controls: &[&[u8]], sequences: usize| {
        let controls = controls.concat();
        let mut der = vec![0x30, controls.len() as u8];
        der.extend(controls);
        der.extend([0x30, 0].repeat(sequences - 1));
        [vec![0x30, der.len() as u8], der].concat()
    };
    for (controls, at, found) in [
        (&[&bad[..]][..], 9, 0),
        (&[&bad[..], &good], 9, 0),
        // After the one that is looked for.
        (&[&good[..], &bad], 9 + good.len() as u64, 1),
    ] {
        let kind = ErrorKind::UnexpectedTag {
            expected: Some(Tag::OBJECT_IDENTIFIER),
            found: Tag::INTEGER,
        };
        let error = || CMCError::ASN1(Error::new(kind.clone(), at));
        let (request, response) = (message(controls, 4), message(controls, 3));
        let request = PKIData::from_der(&request).unwrap();
        let response = PKIResponse::from_der(&response).unwrap();
        assert_eq!(request.control::<SenderNonce>(), Err(error()));
        assert_eq!(response.control::<SenderNonce>(), Err(error()));
        assert_eq!(request.control::<DataReturn>(), Err(error()));
        let read = request.control_sequence.iter().filter(|control| control.is_ok()).count();
        assert_eq!(read, found);
        assert_eq!(request.controls::<SenderNonce>().map(|all| all.count()), Err(error()));
        assert_eq!(response.controls::<DataReturn>().map(|all| all.count()), Err(error()));
    }
}

/// A value after the good one is one too many, though it is not one of the control's.
#[test]
fn a_second_value_of_another_type_is_a_second_value() {
    let good = encoded(&octets(&[1]));
    for second in [&[0x05, 0x00][..], &[0x30, 0x02, 0x02, 0x00]] {
        let count = |id| CMCError::ControlValueCount(BodyPartID(id));
        let control = control_of(oid::ID_CMC_SENDER_NONCE, &[&good, second]);
        let (request, response) = messages(&[control]);
        let request = PKIData::from_der(&request).unwrap();
        assert_eq!(request.control::<SenderNonce>(), Err(count(7)));
        assert_eq!(request.controls::<SenderNonce>().map(|all| all.count()), Err(count(7)));
        let response = PKIResponse::from_der(&response).unwrap();
        assert_eq!(response.control::<SenderNonce>(), Err(count(7)));
        with_requests(&[(oid::ID_CMC_POP_LINK_WITNESS, &[&good, second])], |request| {
            assert_eq!(request.control::<PopLinkWitness>().unwrap_err(), count(201));
        });
    }
}

/// A certification request's attributes and controls are an error if one of them does not
/// decode, and not without the one that is looked for.
#[test]
fn a_certification_request_with_an_undecodable_control_hides_nothing() {
    let witness = encoded(&octets(&[9]));
    // An attribute or a control of this type is found first, and has an INTEGER for its type.
    let first = new_oid!("1.2.3");
    let (good, bad) = (from_hex("06022a03"), from_hex("02022a03"));
    with_requests(
        &[(first, &[&[0x05, 0x00]]), (oid::ID_CMC_POP_LINK_WITNESS, &[&witness])],
        |request| {
            assert!(request.control::<PopLinkWitness>().unwrap().is_some());
            let mut der = encoded(request);
            let at = der.windows(4).position(|w| w == good).unwrap();
            der[at..at + 4].copy_from_slice(&bad);
            let request = decode_from_slice::<TaggedRequest<'_>>(&der, &Config::DER).unwrap();
            let kind = ErrorKind::UnexpectedTag {
                expected: Some(Tag::OBJECT_IDENTIFIER),
                found: Tag::INTEGER,
            };
            let error = CMCError::ASN1(Error::new(kind, at as u64));
            assert_eq!(request.control::<PopLinkWitness>().unwrap_err(), error);
            assert_eq!(request.control::<ChangeSubjectName>().unwrap_err(), error);
        },
    );
}

/// A control of a certification request with a default, which DER does not encode.
#[derive(Asn1, Debug, PartialEq)]
struct Defaulted {
    #[asn1(default = true)]
    flag: bool,
}

impl Control<'_> for Defaulted {
    const ATTR_TYPE: OID<'static> = OTHER;
    const PLACE: ControlPlace = ControlPlace::CertificationRequest;
}

/// The value of a request's control is read under the rules the request was, and under BER if
/// the request was made here.
#[test]
fn a_certification_requests_control_is_read_under_its_rules() {
    let default = from_hex("30030101ff");
    let refused = |request: &TaggedRequest<'_>| {
        let refusal = request.control::<Defaulted>().unwrap_err();
        let CMCError::InvalidControlValue(BodyPartID(201), e) = &refusal else {
            panic!("{refusal:?}")
        };
        assert_eq!(*e.kind(), ErrorKind::DefaultValueEncoded);
    };
    with_requests(&[(OTHER, &[&default])], |request| {
        let der = encoded(request);
        refused(&decode_from_slice(&der, &Config::DER).unwrap());
        let ber: TaggedRequest<'_> = decode_from_slice(&der, &Config::BER).unwrap();
        assert_eq!(ber.control::<Defaulted>(), Ok(Some(Defaulted { flag: true })));
    });

    let values = [Any::from_der(&default).unwrap()];
    let attributes = [Attribute { r#type: OTHER, values: SetOf::from_slice(&values) }];
    let (pkcs10, crmf) = (from_hex(PKCS10), from_hex(CERT_REQ_MSG));
    let mut request = CertificationRequest::from_der(&pkcs10).unwrap();
    request.certification_request_info.value.attributes = SetOf::from_slice(&attributes);
    let tcr = TaggedRequest::tcr(TaggedCertificationRequest {
        body_part_id: BodyPartID(201),
        certification_request: request,
    });
    assert_eq!(tcr.control::<Defaulted>(), Ok(Some(Defaulted { flag: true })));
    let controls = [AttributeTypeAndValue { r#type: OTHER, value: values[0].clone() }];
    let mut request = CertReqMsg::from_der(&crmf).unwrap();
    request.cert_req.value.controls = Some(Controls(SequenceOf::from_slice(&controls)));
    let crm = TaggedRequest::crm(request);
    assert_eq!(crm.control::<Defaulted>(), Ok(Some(Defaulted { flag: true })));

    // So is a control of a message that is made here.
    let control = TaggedAttribute {
        body_part_id: BodyPartID(7),
        attr_type: OTHER,
        attr_values: SetOf::from_slice(&values),
    };
    assert_eq!(control.value::<Defaulted>(), Ok(Some(Defaulted { flag: true })));
}

/// A request of a CMS message, numbered 1, a control, 2, a certification request, 201, and
/// other data, 4.
fn outer(nested: &[u8]) -> Vec<u8> {
    let content = encoded(&octets(nested));
    let content_info = ContentInfo {
        content_type: new_oid!("1.2.840.113549.1.7.1"),
        content: Any::from_der(&content).unwrap(),
    };
    let mut scratch = vec![0u8; nested.len() + 512];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    builder.add_content_info(&content_info).unwrap();
    builder.add_control(&QueryPending(octets(b"token"))).unwrap();
    let crmf = from_hex(CERT_REQ_MSG);
    let other = Any::from_der(&[0x05, 0x00]).unwrap();
    let other =
        OtherMsg { body_part_id: BodyPartID(4), other_msg_type: OTHER, other_msg_value: other };
    builder.add_tagged_other_msg(&other).unwrap();
    builder.add_cert_req_msg(&CertReqMsg::from_der(&crmf).unwrap()).unwrap();
    builder.finish().unwrap().to_vec()
}

#[test]
fn a_reference_is_followed_through_the_messages() {
    let nested = messages(&[control_of(OTHER, &[])]).0;
    let message = outer(&nested);
    let message = PKIData::from_der(&message).unwrap();
    let resolve = |ids: &[u32]| {
        let ids: Vec<BodyPartID> = ids.iter().copied().map(BodyPartID).collect();
        let path = BodyPartPath::from_slice(&ids);
        message.resolve(&mut path.iter()).unwrap()
    };
    assert!(matches!(resolve(&[0]), Some(BodyPart::Current)));
    assert!(matches!(resolve(&[1]), Some(BodyPart::ContentInfo(_))));
    assert!(matches!(resolve(&[2]), Some(BodyPart::Control(_))));
    assert!(matches!(resolve(&[1, 7]), Some(BodyPart::ContentInfo(_))));
    // To no part, and through what has none inside it.
    for nowhere in [&[3][..], &[3, 7], &[0, 1], &[2, 7], &[201, 7], &[4, 7], &[]] {
        assert!(resolve(nowhere).is_none(), "{nowhere:?}");
    }
    assert!(matches!(resolve(&[201]), Some(BodyPart::Request(_))));
    assert!(matches!(resolve(&[4]), Some(BodyPart::OtherMsg(_))));
    // A next number that does not decode is not the end of the path: { 2, -1 } and { 1, -1 }.
    for (path, there) in [("30060201020201ff", false), ("30060201010201ff", true)] {
        let path = from_hex(path);
        let path = decode_from_slice::<BodyPartPath<'_>>(&path, &Config::DER).unwrap();
        let mut ids = path.iter();
        assert_eq!(message.resolve(&mut ids).unwrap().is_some(), there);
        assert!(message.resolve(&mut ids).is_err());
    }

    // The whole way, for both forms of a reference.
    let ids = [BodyPartID(1), BodyPartID(7)];
    let reference = BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&ids));
    let (path, short) = (reference.path(), BodyPartReference::BodyPartID(BodyPartID(2)));
    assert_eq!((path.len(), short.path().len()), (2, 1));
    let mut ids = path.iter();
    let Some(BodyPart::ContentInfo(found)) = message.resolve(&mut ids).unwrap() else { panic!() };
    let inside = found.content_info.content.decode_as::<OctetString<'_>>(&Config::DER).unwrap();
    let inside = PKIData::from_der(inside.as_bytes()).unwrap();
    let Some(BodyPart::Control(found)) = inside.resolve(&mut ids).unwrap() else { panic!() };
    assert_eq!(found.body_part_id, BodyPartID(7));
    assert!(inside.resolve(&mut ids).unwrap().is_none());
    assert_eq!(short.path().iter().collect::<Vec<_>>(), [Ok(BodyPartID(2))]);
    let found = message.resolve(&mut short.path().iter()).unwrap();
    assert!(matches!(found, Some(BodyPart::Control(_))));

    // In a response too; a number that is out of range is an error.
    let response = messages(&[control_of(OTHER, &[])]).1;
    let response = PKIResponse::from_der(&response).unwrap();
    for (id, there) in [(7, true), (0, true), (8, false)] {
        let ids = [BodyPartID(id)];
        let path = BodyPartPath::from_slice(&ids);
        assert_eq!(response.resolve(&mut path.iter()).unwrap().is_some(), there, "{id}");
    }
    let negative = [0x30, 0x03, 0x02, 0x01, 0xFF];
    let path = decode_from_slice::<BodyPartPath<'_>>(&negative, &Config::DER).unwrap();
    let out_of_range = Error::new(ErrorKind::InvalidValue(ValueError::IntegerOutOfRange), 4);
    assert_eq!(response.resolve(&mut path.iter()).unwrap_err(), CMCError::ASN1(out_of_range));
}

/// `cMCStatus` and `failInfo` are integers, and one that has no name is kept.
#[test]
fn status_and_failure_values_with_no_name_are_kept() {
    let status = |value: &str, fail_info: &str| {
        from_hex(&format!(
            "30{:02x}{value}3003020107{fail_info}",
            (value.len() + fail_info.len()) / 2 + 5
        ))
    };
    for (value, n) in [
        ("020101", 1),
        ("020108", 8),
        ("0201ff", -1),
        ("020203e8", 1000),
        ("02087fffffffffffffff", i64::MAX),
    ] {
        let der = status("020102", value);
        let (request, _) = messages(&[
            control_of(oid::ID_CMC_STATUS_INFO_V2, &[&status(value, "")]),
            control_of(oid::ID_CMC_STATUS_INFO_V2, &[&der]),
            control_of(oid::ID_CMC_STATUS_INFO, &[&der]),
        ]);
        // In a request, where RFC 10002 Sections 6.7 and 6.14 have a client send one.
        let request = PKIData::from_der(&request).unwrap();
        let found: Vec<_> =
            request.controls::<CMCStatusInfoV2>().unwrap().map(|(_, s)| s).collect();
        assert_eq!(found[0].cmc_status, CMCStatus(n));
        assert_eq!(found[1].other_info, Some(OtherInfoV2::failInfo(CMCFailInfo(n))));
        let old = request.control::<CMCStatusInfo>().unwrap().unwrap();
        assert_eq!(old.other_info, Some(OtherInfo::failInfo(CMCFailInfo(n))));
    }
    // More than 64 bits are not.
    let (request, _) = messages(&[control_of(
        oid::ID_CMC_STATUS_INFO_V2,
        &[&status("0209008000000000000000", "")],
    )]);
    let refusal = PKIData::from_der(&request).unwrap().control::<CMCStatusInfoV2>().unwrap_err();
    let CMCError::InvalidControlValue(BodyPartID(7), e) = refusal else { panic!("{refusal:?}") };
    assert_eq!(*e.kind(), ErrorKind::InvalidValue(ValueError::IntegerOutOfRange));
}

#[test]
fn the_names_are_of_rfc_10002s_values() {
    let statuses = [
        CMCStatus::SUCCESS,
        CMCStatus::FAILED,
        CMCStatus::PENDING,
        CMCStatus::NO_SUPPORT,
        CMCStatus::CONFIRM_REQUIRED,
        CMCStatus::POP_REQUIRED,
        CMCStatus::PARTIAL,
    ];
    assert_eq!(statuses.map(|s| s.0), [0, 2, 3, 4, 5, 6, 7]);
    let failures = [
        CMCFailInfo::BAD_ALG,
        CMCFailInfo::BAD_MESSAGE_CHECK,
        CMCFailInfo::BAD_REQUEST,
        CMCFailInfo::BAD_TIME,
        CMCFailInfo::BAD_CERT_ID,
        CMCFailInfo::UNSUPPORTED_EXT,
        CMCFailInfo::MUST_ARCHIVE_KEYS,
        CMCFailInfo::BAD_IDENTITY,
        CMCFailInfo::POP_REQUIRED,
        CMCFailInfo::POP_FAILED,
        CMCFailInfo::NO_KEY_REUSE,
        CMCFailInfo::INTERNAL_CA_ERROR,
        CMCFailInfo::TRY_LATER,
        CMCFailInfo::AUTH_DATA_FAIL,
    ];
    assert!(failures.iter().map(|f| f.0).eq(0..=13));
}

/// Each name is written as RFC 10002 Sections 6.1.3 and 6.1.4 write it.
#[test]
fn a_status_and_a_failure_are_shown_by_name() {
    let shown = |values: [i64; 10]| values.map(|value| CMCStatus(value).to_string());
    assert_eq!(
        shown([0, 1, 2, 3, 4, 5, 6, 7, 8, -1]),
        [
            "success", "1", "failed", "pending", "noSupport", "confirmRequired", "popRequired",
            "partial", "8", "-1"
        ]
    );
    let shown: Vec<String> = (-1..=14).map(|value| CMCFailInfo(value).to_string()).collect();
    assert_eq!(
        shown,
        [
            "-1", "badAlg", "badMessageCheck", "badRequest", "badTime", "badCertId",
            "unsupportedExt", "mustArchiveKeys", "badIdentity", "popRequired", "popFailed",
            "noKeyReuse", "internalCAError", "tryLater", "authDataFail", "14"
        ]
    );
    assert_eq!(CMCFailInfo(1999).to_string(), "1999");
    assert_eq!(format!("{:>8}|{:<5}|", CMCStatus::FAILED, CMCStatus(9)), "  failed|9    |");
}

/// What is read whatever it says is written only as RFC 10002 has it.
#[test]
fn a_status_is_written_as_rfc_10002_has_it() {
    let time = from_hex("180f32303237303230333034303530365a");
    let time = decode_from_slice::<GeneralizedTime>(&time, &Config::DER);
    let pend = PendInfo { pend_token: octets(b"pend"), pend_time: time.unwrap() };
    let extended = ExtendedFailInfo {
        fail_info_oid: OTHER,
        fail_info_value: Any::from_der(&[0x05, 0x00]).unwrap(),
    };
    let (ids, references) = ([BodyPartID(1)], [BodyPartReference::BodyPartID(BodyPartID(1))]);
    let add = |status, old: Option<OtherInfo<'_>>, new: Option<OtherInfoV2<'_>>| {
        let list = BodyPartList::from_slice(&ids);
        let mut scratch = [0u8; 256];
        let mut builder = PKIResponseBuilder::new(&mut scratch);
        let mut v2 = CMCStatusInfoV2::new(status, &references).with_status_string("text");
        v2 = new.into_iter().fold(v2, CMCStatusInfoV2::with_other_info);
        let added = builder.add_control(&v2);
        if old.is_some() || v2.other_info.is_none() {
            let mut v1 = CMCStatusInfo::new(status, list).with_status_string("text");
            v1 = old.into_iter().fold(v1, CMCStatusInfo::with_other_info);
            assert_eq!(builder.add_control(&v1).is_ok(), added.is_ok());
        }
        added.map(|_| ())
    };
    let fail = |code| {
        (
            Some(OtherInfo::failInfo(CMCFailInfo(code))),
            Some(OtherInfoV2::failInfo(CMCFailInfo(code))),
        )
    };
    let refused = |what| Err(CMCError::InvalidForCreation(what));
    for status in -1..=9 {
        let defined = matches!(status, 0 | 2..=7);
        let undefined = refused("a CMCStatus that RFC 10002 does not define");
        let status = CMCStatus(status);
        assert_eq!(add(status, None, None), if defined { Ok(()) } else { undefined });
        if !defined {
            continue;
        }
        let may = |allowed, what| if allowed { Ok(()) } else { refused(what) };
        let failed = may(status == CMCStatus::FAILED, "a status other than failed has no failInfo");
        let (old, new) = fail(2);
        assert_eq!(add(status, old, new), failed);
        assert_eq!(
            add(status, None, Some(OtherInfoV2::extendedFailInfo(extended.clone()))),
            failed
        );
        let pending = matches!(status, CMCStatus::PENDING | CMCStatus::PARTIAL);
        let pending = may(pending, "a status other than pending and partial has no pendInfo");
        let (old, new) = (OtherInfo::pendInfo(pend.clone()), OtherInfoV2::pendInfo(pend.clone()));
        assert_eq!(add(status, Some(old), Some(new)), pending);
    }
    for (code, allowed) in [
        (-1, false),
        (0, true),
        (13, true),
        (14, false),
        (999, false),
        (1000, true),
        (1999, true),
        (2000, false),
    ] {
        let (old, new) = fail(code);
        let what = "a CMCFailInfo is one of RFC 10002's or in the range from 1000 to 1999";
        let expected = if allowed { Ok(()) } else { refused(what) };
        assert_eq!(add(CMCStatus::FAILED, old, new), expected, "{code}");
    }
}

/// An empty list where the syntax has `SIZE (1..MAX)` is not written, and a value that is
/// refused leaves the message as it was.
#[test]
fn an_empty_list_is_not_written() {
    let mut scratch = [0u8; 64];
    let mut builder = PKIResponseBuilder::new(&mut scratch);
    let violated =
        |r| matches!(r, Err(CMCError::ASN1(e)) if *e.kind() == ErrorKind::ConstraintViolated);
    assert!(violated(builder.add_control(&CMCStatusInfoV2::new(CMCStatus::SUCCESS, &[]))));
    let none = BodyPartList::from_slice(&[]);
    assert!(violated(builder.add_control(&CMCStatusInfo::new(CMCStatus::SUCCESS, none.clone()))));
    assert!(violated(builder.add_control(&BatchResponses(none.clone()))));
    assert!(violated(builder.add_control(&ResponseBody(BodyPartPath::from_slice(&[])))));
    let none_processed = ControlsProcessed { body_list: SequenceOf::from_slice(&[]) };
    assert!(violated(builder.add_control(&none_processed)));
    assert!(none.is_empty());
    // Nor is one that does not fit.
    let long = [0u8; 64];
    assert!(builder.add_control(&DataReturn(octets(&long))).is_err());
    assert_eq!(builder.add_control(&DataReturn(octets(&[1]))), Ok(BodyPartID(1)));
    let message = builder.finish().unwrap();
    assert_eq!(PKIResponse::from_der(message).unwrap().control_sequence.len(), 1);
}

/// A value is read under the rules its message was.
#[test]
fn a_value_is_read_under_the_messages_rules() {
    // ModCertTemplate { { 0 }, { 201 }, replace TRUE, {} }: DER leaves the default out.
    let template = from_hex("301030030201003004020200c90101ff3000");
    let (request, _) = messages(&[control_of(oid::ID_CMC_MOD_CERT_TEMPLATE, &[&template])]);
    let strict = PKIData::from_der(&request).unwrap();
    let refusal = strict.control::<ModCertTemplate>().unwrap_err();
    assert!(matches!(refusal, CMCError::InvalidControlValue(BodyPartID(7), _)), "{refusal:?}");

    let ber = ber_common::ber_of(&request);
    assert!(PKIData::from_der(&ber).is_err());
    for read in [
        PKIData::from_ber_with(&ber, &Config::BER).unwrap(),
        PKIData::from_ber_allow_any_body_part_id(&ber, &Config::BER).unwrap(),
    ] {
        let value = read.control::<ModCertTemplate>().unwrap().unwrap();
        assert!(value.replace);
        assert_eq!(value.cert_references.iter().collect::<Vec<_>>(), [Ok(BodyPartID(201))]);
        // What is written is DER, with the default left out.
        assert_eq!(encoded(&value), from_hex("300d30030201003004020200c93000"));
    }
}

/// What an EncryptedPOP is made of, and what it is not made of.
#[test]
fn an_encrypted_pop_has_a_request_and_enveloped_data() {
    let (pkcs10, crmf) = (from_hex(PKCS10), from_hex(CERT_REQ_MSG));
    let tcr = encoded(&TaggedRequest::tcr(TaggedCertificationRequest {
        body_part_id: BodyPartID(1),
        certification_request: CertificationRequest::from_der(&pkcs10).unwrap(),
    }));
    let request = CertReqMsg::from_der(&crmf).unwrap();
    let crm = encoded(&TaggedRequest::crm(request.clone()));
    let mut no_subject = request;
    no_subject.cert_req.value.cert_template.subject = None;
    let no_subject = encoded(&TaggedRequest::crm(no_subject));
    let sha256 = bouncycastle_pkix::x509::AlgorithmIdentifier {
        algorithm: new_oid!("2.16.840.1.101.3.4.2.1"),
        parameters: None,
    };
    let add = |request: &[u8], content_type: OID<'_>| {
        let pop = EncryptedPOP {
            request: decode_from_slice(request, &Config::DER).unwrap(),
            cms: ContentInfo { content_type, content: Any::from_der(&[0x05, 0x00]).unwrap() },
            the_pop_alg_id: sha256.clone(),
            witness_alg_id: sha256.clone(),
            witness: octets(&[1]),
        };
        let mut scratch = [0u8; 512];
        PKIResponseBuilder::new(&mut scratch).add_control(&pop)
    };
    let (enveloped, auth_enveloped) =
        (new_oid!("1.2.840.113549.1.7.3"), new_oid!("1.2.840.113549.1.9.16.1.23"));
    for request in [&tcr, &crm] {
        assert_eq!(add(request, enveloped.clone()), Ok(BodyPartID(1)));
        assert_eq!(add(request, auth_enveloped.clone()), Ok(BodyPartID(1)));
        for other in [OTHER, new_oid!("1.2.840.113549.1.7.1"), new_oid!("1.2.840.113549.1.7.2")] {
            let refusal = "the cms of an EncryptedPOP is an EnvelopedData or an AuthEnvelopedData";
            assert_eq!(add(request, other), Err(CMCError::InvalidForCreation(refusal)));
        }
    }
    let refusal =
        "a CRMF request in a PKIData needs the subject and the public key in its template";
    assert_eq!(add(&no_subject, enveloped), Err(CMCError::InvalidForCreation(refusal)));
}

/// The octets of the request are those that were received, in BER too, and what is written is
/// DER.
#[test]
fn an_encrypted_pop_keeps_the_request_as_received() {
    let crmf = from_hex(CERT_REQ_MSG);
    let request = encoded(&TaggedRequest::crm(CertReqMsg::from_der(&crmf).unwrap()));
    // The same with the length of the CertReqMsg in one octet more than it needs.
    assert_eq!(request[..2], [0xA1, 0x81]);
    let mut received = vec![0xA1, 0x82, 0x00];
    received.extend(&request[2..]);
    let algorithm = from_hex("300b0609608648016503040201");
    let cms = from_hex("300f06092a864886f70d010703a0020500");
    let members = [&received[..], &cms, &algorithm, &algorithm, &from_hex("040101")].concat();
    let mut ber = vec![0x30, 0x82, 0, members.len() as u8];
    ber.extend(&members);
    let pop = decode_from_slice::<EncryptedPOP<'_>>(&ber, &Config::BER).unwrap();
    assert_eq!(pop.request.raw, received);
    assert!(encoded(&pop).windows(request.len()).any(|w| w == request));
    assert!(decode_from_slice::<EncryptedPOP<'_>>(&ber, &Config::DER).is_err());
}

/// 0 is the message itself, which is no member of `cmsSequence` and no certification request.
#[test]
fn a_reference_to_0_is_written_only_for_a_message() {
    let mut scratch = [0u8; 256];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    let refused = |what| Err(CMCError::InvalidForCreation(what));
    assert_eq!(
        builder.add_control(&AuthPublish(BodyPartID::CURRENT)),
        refused("an AuthPublish names a member of cmsSequence, and 0 is none")
    );
    assert_eq!(builder.add_control(&AuthPublish(BodyPartID(1))), Ok(BodyPartID(1)));
    let (current, ids) = ([BodyPartID::CURRENT], [BodyPartID(201), BodyPartID::CURRENT]);
    let template = from_hex("3000");
    let mut change = ModCertTemplate {
        pki_data_reference: BodyPartPath::from_slice(&current),
        cert_references: BodyPartList::from_slice(&ids),
        replace: true,
        cert_template: decode_from_slice(&template, &Config::DER).unwrap(),
    };
    assert_eq!(
        builder.add_control(&change),
        refused("a certReferences of ModCertTemplate names certification requests, and 0 is none")
    );
    change.cert_references = BodyPartList::from_slice(&ids[..1]);
    assert_eq!(builder.add_control(&change), Ok(BodyPartID(2)));

    let mut add = AddExtensions {
        pki_data_reference: BodyPartID::CURRENT,
        cert_references: SequenceOf::from_slice(&ids),
        extensions: SequenceOf::from_slice(&[]),
    };
    assert_eq!(
        builder.add_control(&add),
        refused("a certReferences of AddExtensions names certification requests, and 0 is none")
    );
    add.cert_references = SequenceOf::from_slice(&ids[..1]);
    assert_eq!(builder.add_control(&add), Ok(BodyPartID(3)));
}

/// The proofs with SHA-1 are not written under their identifiers either.
#[test]
fn a_sha1_proof_is_not_added_by_its_identifier() {
    let (mut data, mut answer) = ([0u8; 64], [0u8; 64]);
    let mut data = PKIDataBuilder::new(&mut data);
    let mut answer = PKIResponseBuilder::new(&mut answer);
    for id in [oid::ID_CMC_IDENTITY_PROOF, oid::ID_CMC_POP_LINK_WITNESS] {
        let refusal = "an IdentityProof or a PopLinkWitness, whose SHA-1 is fixed, is not written";
        let refused = Err(CMCError::InvalidForCreation(refusal));
        assert_eq!(data.add_other_control(&id, &octets(&[1; 20])), refused);
        assert_eq!(answer.add_other_control(&id, &octets(&[1; 20])), refused);
    }
    let v2 = oid::ID_CMC_IDENTITY_PROOF_V2;
    assert_eq!(data.add_other_control(&v2, &octets(&[1; 20])), Ok(BodyPartID(1)));
}

/// The comparison of each proof and of the revocation secret: the same octets and no others, of
/// the same length, and never an empty value.
#[test]
fn a_proof_and_a_secret_are_compared_in_their_types() {
    let algorithm = bouncycastle_pkix::x509::AlgorithmIdentifier {
        algorithm: new_oid!("2.16.840.1.101.3.4.2.1"),
        parameters: None,
    };
    let pkcs10 = from_hex(PKCS10);
    let tcr = encoded(&TaggedRequest::tcr(TaggedCertificationRequest {
        body_part_id: BodyPartID(1),
        certification_request: CertificationRequest::from_der(&pkcs10).unwrap(),
    }));
    let matches = |received: &[u8], expected: &[u8]| {
        let received = octets(received);
        let revoke = RevokeRequest {
            issuer_name: Name(SequenceOf::from_slice(&[])),
            serial_number: Int::new(&[7]).unwrap(),
            reason: CRLReason::KeyCompromise,
            invalidity_date: None,
            shared_secret: Some(received.clone()),
            comment: None,
        };
        let identity = IdentityProofV2 {
            proof_alg_id: algorithm.clone(),
            mac_alg_id: algorithm.clone(),
            witness: received.clone(),
        };
        let link = PopLinkWitnessV2 {
            key_gen_algorithm: algorithm.clone(),
            mac_algorithm: algorithm.clone(),
            witness: received.clone(),
        };
        let encrypted = EncryptedPOP {
            request: decode_from_slice(&tcr, &Config::DER).unwrap(),
            cms: ContentInfo { content_type: OTHER, content: Any::from_der(&[5, 0]).unwrap() },
            the_pop_alg_id: algorithm.clone(),
            witness_alg_id: algorithm.clone(),
            witness: received.clone(),
        };
        let decrypted = DecryptedPOP {
            body_part_id: BodyPartID(1),
            the_pop_alg_id: algorithm.clone(),
            the_pop: received.clone(),
        };
        [
            revoke.shared_secret_matches(expected),
            identity.witness_matches(expected),
            link.witness_matches(expected),
            encrypted.witness_matches(expected),
            decrypted.the_pop_matches(expected),
            IdentityProof(received.clone()).matches(expected),
            PopLinkWitness(received.clone()).matches(expected),
            bouncycastle_pkix::cmc::secrets_match(received.as_bytes(), expected),
        ]
    };
    let value: Vec<u8> = (1..=20).collect();
    assert_eq!(matches(&value, &value), [true; 8]);
    for i in 0..value.len() {
        let mut other = value.clone();
        other[i] ^= 0x80;
        assert_eq!(matches(&value, &other), [false; 8], "{i}");
    }
    assert_eq!(matches(&value, &value[..19]), [false; 8]);
    assert_eq!(matches(&value[..19], &value), [false; 8]);
    assert_eq!(matches(&value, &[]), [false; 8]);
    assert_eq!(matches(&[], &value), [false; 8]);
    // A record without a secret is not one that an empty secret matches.
    assert_eq!(matches(&[], &[]), [false; 8]);

    let none = RevokeRequest {
        issuer_name: Name(SequenceOf::from_slice(&[])),
        serial_number: Int::new(&[7]).unwrap(),
        reason: CRLReason::KeyCompromise,
        invalidity_date: None,
        shared_secret: None,
        comment: None,
    };
    assert!(!none.shared_secret_matches(&value) && !none.shared_secret_matches(&[]));
}

/// A secret is not in what `Debug` shows.
#[test]
fn debug_shows_no_secret() {
    let secret = b"\x5a\x5b\x5c\x5d";
    let shown = |debug: String| {
        for part in ["90, 91", "5a5b", "Z[", "5a, 5b"] {
            assert!(!debug.to_lowercase().contains(&part.to_lowercase()), "{debug}");
        }
        debug
    };
    let sha256 = bouncycastle_pkix::x509::AlgorithmIdentifier {
        algorithm: new_oid!("2.16.840.1.101.3.4.2.1"),
        parameters: None,
    };
    let revoke = RevokeRequest {
        issuer_name: Name(SequenceOf::from_slice(&[])),
        serial_number: Int::new(&[7]).unwrap(),
        reason: CRLReason::KeyCompromise,
        invalidity_date: None,
        shared_secret: Some(octets(secret)),
        comment: Some(UTF8String::new("lost")),
    };
    let debug = shown(format!("{revoke:?}"));
    assert!(debug.contains("redacted") && debug.contains("lost"), "{debug}");
    let none = RevokeRequest { shared_secret: None, ..revoke };
    assert!(format!("{none:?}").contains("shared_secret: None"));
    let pop = DecryptedPOP {
        body_part_id: BodyPartID(201),
        the_pop_alg_id: sha256,
        the_pop: octets(secret),
    };
    assert!(shown(format!("{pop:?}")).contains("201"));
    assert_eq!(shown(format!("{:?}", PopLinkRandom(octets(secret)))), "PopLinkRandom(<4 octets>)");
}

/// Every control of a message that is cut, or has one octet changed, is read or refused.
#[test]
fn changed_controls_are_read_or_refused() {
    fn read_all(message: &[u8]) {
        let Ok(request) = PKIData::from_ber_with(message, &Config::BER) else { return };
        macro_rules! read {
            ($($control:ident)*) => { $(
                let _ = request.controls::<$control>().map(|all| all.map(|c| format!("{c:?}")).count());
                let _ = request.control::<$control>();
            )* };
        }
        read!(CMCStatusInfo CMCStatusInfoV2 AddExtensions ModCertTemplate EncryptedPOP GetCRL
            RevokeRequest CMCPublicationInfo ControlsProcessed LraPopWitness PublishTrustAnchors);
    }
    let pkcs10 = from_hex(PKCS10);
    let request = TaggedRequest::tcr(TaggedCertificationRequest {
        body_part_id: BodyPartID(1),
        certification_request: CertificationRequest::from_der(&pkcs10).unwrap(),
    });
    let algorithm = bouncycastle_pkix::x509::AlgorithmIdentifier {
        algorithm: new_oid!("2.16.840.1.101.3.4.2.1"),
        parameters: None,
    };
    let der = encoded(&request);
    let enveloped = new_oid!("1.2.840.113549.1.7.3");
    let pop = EncryptedPOP {
        request: decode_from_slice(&der, &Config::DER).unwrap(),
        cms: ContentInfo {
            content_type: enveloped,
            content: Any::from_der(&[0x05, 0x00]).unwrap(),
        },
        the_pop_alg_id: algorithm.clone(),
        witness_alg_id: algorithm,
        witness: octets(&[1]),
    };
    let references = [
        BodyPartReference::BodyPartID(BodyPartID(1)),
        BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&[BodyPartID(1), BodyPartID(2)])),
    ];
    let status = CMCStatusInfoV2::new(CMCStatus::FAILED, &references)
        .with_status_string("text")
        .with_other_info(OtherInfoV2::failInfo(CMCFailInfo::POP_REQUIRED));
    let mut scratch = [0u8; 1024];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    builder.add_control(&pop).unwrap();
    builder.add_control(&status).unwrap();
    builder.add_other_control(&OTHER, &Null).unwrap();
    let message = builder.finish().unwrap().to_vec();
    read_all(&message);
    for i in 0..message.len() {
        read_all(&message[..i]);
        for change in [1, 0x80, 0xFF] {
            let mut changed = message.clone();
            changed[i] ^= change;
            read_all(&changed);
        }
    }
}
