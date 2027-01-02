//! CMC's messages made and read here: the builders, the numbers of the parts and what they
//! name, BER, and hostile input.

use super::ber_common;
use super::cmc_common;

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, Encode, Error, ErrorKind, Int, Null, OID, OctetString, SequenceOf, SetOf,
    Tolerance, Tolerances, UTF8String, ValueError, WithRaw, decode_from_slice, encode_to_slice,
    oid as new_oid,
};
use bouncycastle_pkix::cmc::{
    BodyPart, BodyPartID, BodyPartPath, BodyPartReference, CMCError, CMCUnsignedData, OtherMsg,
    OtherRequest, PKIData, PKIDataBuilder, PKIResponse, PKIResponseBuilder, TaggedAttribute,
    TaggedContentInfo, TaggedRequest, oid,
};
use bouncycastle_pkix::cms::{CMSError, ContentInfo};
use bouncycastle_pkix::crmf::{
    CertReqMsg, CertReqMsgBuilder, POPOPrivKey, POPOSigningKey, POPOSigningKeyInput,
    ProofOfPossession, RegInfoBuilder, SubsequentMessage,
};
use bouncycastle_pkix::pkcs::CertificationRequest;

use cmc_common::{CERT_REQ_MSG, PKCS10, from_hex, written};

const OTHER: OID<'static> = new_oid!("1.3.6.1.4.1.22554.999.1");
const DATA: OID<'static> = new_oid!("1.2.840.113549.1.7.1");

fn asn1(kind: ErrorKind, offset: u64) -> CMCError {
    CMCError::ASN1(Error::new(kind, offset))
}

/// A `ContentInfo` of type data.
fn data() -> ContentInfo<'static> {
    ContentInfo { content_type: DATA, content: Any::from_der(&[0x04, 0x02, 0x01, 0x02]).unwrap() }
}

/// DER of `tag` over `contents`.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    match len {
        0..=0x7F => out.push(len as u8),
        0x80..=0xFF => out.extend([0x81, len as u8]),
        0x100..=0xFFFF => out.extend([0x82, (len >> 8) as u8, len as u8]),
        _ => out.extend([0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(contents);
    out
}

/// A control of no values numbered `id`, which may be one no control can have.
fn raw_control(id: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&tlv(0x02, id)[..], &[0x06, 0x01, 0x2A, 0x31, 0x00]].concat())
}

fn control(id: u32) -> Vec<u8> {
    let bytes = [&[0][..], &id.to_be_bytes()].concat();
    let start = (0..4).find(|i| bytes[*i] != 0 || bytes[i + 1] & 0x80 != 0).unwrap_or(4);
    raw_control(&bytes[start..])
}

/// A `PKIData` of its four sequences' contents.
fn pki_data(sequences: [&[u8]; 4]) -> Vec<u8> {
    tlv(0x30, &sequences.map(|contents| tlv(0x30, contents)).concat())
}

fn of_controls(ids: impl IntoIterator<Item = u32>) -> Vec<u8> {
    pki_data([&ids.into_iter().flat_map(control).collect::<Vec<u8>>(), &[], &[], &[]])
}

/// A message with every kind of part: 1 a control, 2 a PKCS #10 request, 201 a CRMF one, 202
/// one of another kind, 203 a CMS message, 204 other data and 205 a control.
fn every_part() -> Vec<u8> {
    let (pkcs10, crmf) = (from_hex(PKCS10), from_hex(CERT_REQ_MSG));
    let mut scratch = [0u8; 1024];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    builder.add_other_control(&oid::ID_CMC_SENDER_NONCE, &OctetString::new(&[0x5A; 16])).unwrap();
    builder.add_certification_request(&CertificationRequest::from_der(&pkcs10).unwrap()).unwrap();
    builder.add_cert_req_msg(&CertReqMsg::from_der(&crmf).unwrap()).unwrap();
    builder.add_other_request(&OTHER, &Null).unwrap();
    builder.add_content_info(&data()).unwrap();
    builder.add_other_msg(&OTHER, &UTF8String::new("other")).unwrap();
    builder.add_other_control(&oid::ID_CMC_DATA_RETURN, &OctetString::new(&[1])).unwrap();
    builder.finish().unwrap().to_vec()
}

/// The parts are numbered as they are added and each goes to its own sequence, whatever the
/// order they come in.
#[test]
fn a_request_is_built_and_read() {
    let (pkcs10, crmf) = (from_hex(PKCS10), from_hex(CERT_REQ_MSG));
    let pkcs10 = CertificationRequest::from_der(&pkcs10).unwrap();
    let crmf = CertReqMsg::from_der(&crmf).unwrap();
    let mut scratch = [0xFFu8; 1024];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    assert_eq!(builder.next_body_part_id(), Ok(BodyPartID(1)));
    let nonce = OctetString::new(&[0x5A; 16]);
    let ids = [
        builder.add_other_msg(&OTHER, &UTF8String::new("other")).unwrap(),
        builder.add_content_info(&data()).unwrap(),
        builder.add_certification_request(&pkcs10).unwrap(),
        builder.add_cert_req_msg(&crmf).unwrap(),
        builder.add_other_request(&OTHER, &Null).unwrap(),
        builder.add_other_control(&oid::ID_CMC_SENDER_NONCE, &nonce).unwrap(),
        builder.add_other_control(&OTHER, &Null).unwrap(),
    ];
    assert_eq!(ids.map(|id| id.0), [1, 2, 3, 201, 202, 203, 204]);
    assert_eq!(builder.next_body_part_id(), Ok(BodyPartID(205)));
    let der = builder.finish().unwrap();

    let request = PKIData::from_der(der).unwrap();
    assert_eq!(request.control_sequence.len(), 2);
    assert_eq!(request.req_sequence.value.len(), 3);
    assert_eq!(request.cms_sequence.len(), 1);
    assert_eq!(request.other_msg_sequence.len(), 1);
    assert_eq!(written(|out| request.encode_out(out)).unwrap(), der);

    let controls: Vec<_> = request.control_sequence.iter().map(Result::unwrap).collect();
    assert_eq!((controls[0].body_part_id, controls[1].body_part_id), (ids[5], ids[6]));
    assert_eq!(controls[0].attr_type, oid::ID_CMC_SENDER_NONCE);
    let values: Vec<_> = controls[0].attr_values.iter().map(Result::unwrap).collect();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].decode_as::<OctetString<'_>>(&Config::DER).unwrap(), nonce);

    let requests: Vec<_> = request.req_sequence.value.iter().map(Result::unwrap).collect();
    let numbers: Vec<_> = requests.iter().map(|r| r.body_part_id().unwrap()).collect();
    assert_eq!(numbers, [ids[2], ids[3], ids[4]]);
    let TaggedRequest::tcr(tcr) = &requests[0] else { panic!() };
    assert_eq!(tcr.certification_request.info_raw(), pkcs10.info_raw());
    let asked = requests.iter().map(|r| r.certification_request().map(|csr| csr.info_raw()));
    assert!(asked.eq([Some(pkcs10.info_raw()), None, None]));
    let TaggedRequest::crm(crm) = &requests[1] else { panic!() };
    // The [1] is over the CertReqMsg and leaves what its proof signs as it was.
    assert_eq!(crm.cert_req.raw, crmf.cert_req.raw);
    let TaggedRequest::orm(orm) = &requests[2] else { panic!() };
    let value = Any::from_der(&[0x05, 0x00]).unwrap();
    let expected = OtherRequest {
        body_part_id: ids[4],
        request_message_type: OTHER,
        request_message_value: value,
    };
    assert_eq!(*orm, expected);

    let content_info = request.cms_sequence.iter().next().unwrap().unwrap();
    assert_eq!(content_info, TaggedContentInfo { body_part_id: ids[1], content_info: data() });
    let message = request.other_msg_sequence.iter().next().unwrap().unwrap();
    assert_eq!((message.body_part_id, message.other_msg_type), (ids[0], OTHER));
    assert_eq!(message.other_msg_value.contents(), b"other");
}

/// The octets of `reqSequence`, "encoded exactly as it appears in the Full PKI Request
/// including the sequence type and length" (RFC 10002 Section 6.2.1).
#[test]
fn the_req_sequence_is_kept_as_it_was_read() {
    let der = every_part();
    let request = PKIData::from_der(&der).unwrap();
    let raw = request.req_sequence.raw;
    let at = der.windows(raw.len()).position(|window| window == raw).unwrap();
    // After the outer header and the controls, and before the CMS messages.
    let controls = encode_to_slice(&request.control_sequence, &mut [0u8; 128]).unwrap().len();
    assert_eq!(at, 4 + controls);
    let value: Any<'_> = decode_from_slice(raw, &Config::DER).unwrap();
    assert_eq!((value.raw().len(), raw[0]), (raw.len(), 0x30));
    assert_eq!(der[at + raw.len()], 0x30);

    let ber = ber_common::ber_of(&der);
    let request = PKIData::from_ber_with(&ber, &Config::BER).unwrap();
    assert_eq!(request.req_sequence.raw, ber_common::ber_of(raw));
    let empty = PKIData::from_der(&[0x30, 8, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0]).unwrap();
    assert_eq!(empty.req_sequence.raw, [0x30, 0]);
}

/// Each request by its number, in the octets it came in, and none where it was not read.
#[test]
fn a_request_is_kept_as_it_was_read() {
    let der = every_part();
    for (message, config) in [(der.clone(), Config::DER), (ber_common::ber_of(&der), Config::BER)] {
        let request = PKIData::from_ber_with(&message, &config).unwrap();
        let raws = [2, 201, 202].map(|id| {
            let found = request.request_as_received(BodyPartID(id)).unwrap().unwrap();
            assert_eq!(found.value.body_part_id(), Ok(BodyPartID(id)));
            found.raw
        });
        assert!(request.req_sequence.raw.windows(raws.concat().len()).any(|w| w == raws.concat()));
        let all = request.requests_as_received().unwrap();
        assert!(all.map(|(id, found)| (id.0, found.raw)).eq([2, 201, 202].into_iter().zip(raws)));
        // A number that no part has, and those of parts that are no requests.
        for id in [0, 1, 7, 203] {
            assert!(request.request_as_received(BodyPartID(id)).unwrap().is_none());
        }
    }
    let request = PKIData::from_der(&der).unwrap();
    let requests: Vec<_> = request.req_sequence.value.iter().map(Result::unwrap).collect();
    let made = PKIData {
        req_sequence: WithRaw { value: SequenceOf::from_slice(&requests), raw: &[] },
        ..request.clone()
    };
    assert!(made.request_as_received(BodyPartID(2)).unwrap().is_none());
    let refused = made.requests_as_received().map(|requests| requests.count());
    assert!(matches!(refused, Err(CMCError::CMS(CMSError::PKIX(PKIXError::NoSignedBytes)))));
    let none = WithRaw { value: SequenceOf::from_slice(&[]), raw: &[][..] };
    let none = PKIData { req_sequence: none, ..request.clone() };
    assert_eq!(none.requests_as_received().unwrap().count(), 0);

    let raw = request.request_as_received(BodyPartID(2)).unwrap().unwrap().raw;
    let twice = pki_data([&[], &[raw, raw].concat(), &[], &[]]);
    let twice = PKIData::from_ber_allow_any_body_part_id(&twice, &Config::DER).unwrap();
    let repeated = CMCError::RepeatedBodyPartID(BodyPartID(2));
    assert_eq!(twice.request_as_received(BodyPartID(2)).err(), Some(repeated));
}

#[test]
fn a_response_is_built_and_read() {
    let mut scratch = [0xFFu8; 256];
    let mut builder = PKIResponseBuilder::new(&mut scratch);
    builder.add_other_msg(&OTHER, &Null).unwrap();
    builder.add_content_info(&data()).unwrap();
    builder.add_other_control(&oid::ID_CMC_QUERY_PENDING, &OctetString::new(&[1])).unwrap();
    let values = [Any::from_der(&[0x02, 0x01, 0x07]).unwrap(), Any::from_der(&[0x05, 0]).unwrap()];
    let two_values = TaggedAttribute {
        body_part_id: BodyPartID(20),
        attr_type: OTHER,
        attr_values: SetOf::from_slice(&values),
    };
    assert_eq!(builder.add_tagged_attribute(&two_values), Ok(BodyPartID(20)));
    let content_info = TaggedContentInfo { body_part_id: BodyPartID(10), content_info: data() };
    assert_eq!(builder.add_tagged_content_info(&content_info), Ok(BodyPartID(10)));
    let message = OtherMsg {
        body_part_id: BodyPartID(u32::MAX),
        other_msg_type: OTHER,
        other_msg_value: values[0].clone(),
    };
    assert_eq!(builder.add_tagged_other_msg(&message), Ok(BodyPartID(u32::MAX)));
    let der = builder.finish().unwrap();

    let response = PKIResponse::from_der(der).unwrap();
    assert_eq!(written(|out| response.encode_out(out)).unwrap(), der);
    let numbers: Vec<_> =
        response.control_sequence.iter().map(|control| control.unwrap().body_part_id.0).collect();
    assert_eq!(numbers, [3, 20]);
    let Some(BodyPart::Control(control)) = response.find(BodyPartID(20)).unwrap() else { panic!() };
    assert_eq!(control.attr_values, two_values.attr_values);
    let Some(BodyPart::ContentInfo(found)) = response.find(BodyPartID(10)).unwrap() else {
        panic!()
    };
    assert_eq!(found, content_info);
    let Some(BodyPart::OtherMsg(found)) = response.find(BodyPartID(u32::MAX)).unwrap() else {
        panic!()
    };
    assert_eq!(found, message);
    assert!(matches!(response.find(BodyPartID::CURRENT), Ok(Some(BodyPart::Current))));
    assert!(matches!(response.find(BodyPartID(4)), Ok(None)));

    // A request's encoding is not a response's, nor the other way about.
    assert!(PKIData::from_der(der).is_err());
    assert!(PKIResponse::from_der(&every_part()).is_err());
}

#[test]
fn a_part_is_found_by_its_number() {
    let der = every_part();
    let ber = ber_common::ber_of(&der);
    for request in
        [PKIData::from_der(&der).unwrap(), PKIData::from_ber_with(&ber, &Config::BER).unwrap()]
    {
        let kind = |id| {
            request.find(BodyPartID(id)).unwrap().map(|part| match part {
                BodyPart::Current => "current",
                BodyPart::Control(c) if c.attr_type == oid::ID_CMC_SENDER_NONCE => "nonce",
                BodyPart::Control(_) => "control",
                BodyPart::Request(TaggedRequest::tcr(_)) => "tcr",
                BodyPart::Request(TaggedRequest::crm(_)) => "crm",
                BodyPart::Request(TaggedRequest::orm(_)) => "orm",
                BodyPart::ContentInfo(_) => "cms",
                BodyPart::OtherMsg(_) => "other",
            })
        };
        let found = [0, 1, 2, 201, 202, 203, 204, 205].map(|id| kind(id).unwrap());
        assert_eq!(found, ["current", "nonce", "tcr", "crm", "orm", "cms", "other", "control"]);
        // A reference to a part that is not there.
        for id in [3, 200, 206, u32::MAX] {
            assert!(kind(id).is_none());
        }
    }
}

/// A message put together by hand from slices, and not by a builder.
#[test]
fn a_message_of_slices_is_checked_as_a_decoded_one() {
    let crmf = from_hex(CERT_REQ_MSG);
    let crmf = CertReqMsg::from_der(&crmf).unwrap();
    let control = |id| TaggedAttribute {
        body_part_id: BodyPartID(id),
        attr_type: OTHER,
        attr_values: SetOf::from_slice(&[]),
    };
    let requests = [TaggedRequest::crm(crmf)];
    let message = |controls| PKIData {
        control_sequence: SequenceOf::from_slice(controls),
        req_sequence: WithRaw { value: SequenceOf::from_slice(&requests), raw: &[] },
        cms_sequence: SequenceOf::from_slice(&[]),
        other_msg_sequence: SequenceOf::from_slice(&[]),
    };
    let controls = [control(300), control(5)];
    let request = message(&controls);
    let der = written(|out| request.encode_out(out)).unwrap();
    assert_eq!(PKIData::from_der(&der).unwrap().control_sequence.len(), 2);
    assert!(matches!(request.find(BodyPartID(5)), Ok(Some(BodyPart::Control(_)))));
    assert!(matches!(request.find(BodyPartID(201)), Ok(Some(BodyPart::Request(_)))));
    assert!(matches!(request.find(BodyPartID(6)), Ok(None)));

    let repeated = [control(201)];
    let zero = [control(1), control(0)];
    for (controls, error) in [
        (&repeated[..], CMCError::RepeatedBodyPartID(BodyPartID(201))),
        (&zero[..], CMCError::ReservedBodyPartID),
    ] {
        let request = message(controls);
        let mut out = [0xFFu8; 512];
        assert_eq!(request.encode_out(&mut out), Err(error));
        assert_eq!(out, [0u8; 512]);
        let response = PKIResponse {
            control_sequence: SequenceOf::from_slice(&zero),
            cms_sequence: SequenceOf::from_slice(&[]),
            other_msg_sequence: SequenceOf::from_slice(&[]),
        };
        out.fill(0xFF);
        assert_eq!(response.encode_out(&mut out), Err(CMCError::ReservedBodyPartID));
        assert_eq!(out, [0u8; 512]);
    }
}

#[test]
fn a_builder_takes_the_callers_numbers_once() {
    let message = |id| OtherMsg {
        body_part_id: BodyPartID(id),
        other_msg_type: OTHER,
        other_msg_value: Any::from_der(&[0x05, 0]).unwrap(),
    };
    let request = |id| {
        TaggedRequest::orm(OtherRequest {
            body_part_id: BodyPartID(id),
            request_message_type: OTHER,
            request_message_value: Any::from_der(&[0x05, 0]).unwrap(),
        })
    };
    let content = |id| TaggedContentInfo { body_part_id: BodyPartID(id), content_info: data() };
    let control = |id| TaggedAttribute {
        body_part_id: BodyPartID(id),
        attr_type: OTHER,
        attr_values: SetOf::from_slice(&[]),
    };
    fn add_four<'s>(
        scratch: &'s mut [u8],
        parts: (&OtherMsg<'_>, &TaggedRequest<'_>, &TaggedContentInfo<'_>, &TaggedAttribute<'_>),
    ) -> PKIDataBuilder<'s> {
        let mut builder = PKIDataBuilder::new(scratch);
        builder.add_tagged_other_msg(parts.0).unwrap();
        builder.add_tagged_request(parts.1).unwrap();
        builder.add_tagged_content_info(parts.2).unwrap();
        builder.add_tagged_attribute(parts.3).unwrap();
        builder
    }
    let (fortieth, thirtieth, twentieth, tenth) =
        (message(40), request(30), content(20), control(10));
    let parts = (&fortieth, &thirtieth, &twentieth, &tenth);
    let mut scratch = [0u8; 256];
    for id in [10, 20, 30, 40] {
        for kind in 0..4 {
            let mut builder = add_four(&mut scratch, parts);
            let added = match kind {
                0 => builder.add_tagged_other_msg(&message(id)),
                1 => builder.add_tagged_request(&request(id)),
                2 => builder.add_tagged_content_info(&content(id)),
                _ => builder.add_tagged_attribute(&control(id)),
            };
            assert_eq!(added, Ok(BodyPartID(id)));
            // Found when the message is finished, and not before.
            assert_eq!(builder.finish(), Err(CMCError::RepeatedBodyPartID(BodyPartID(id))));
        }
    }
    let mut builder = add_four(&mut scratch, parts);
    assert_eq!(builder.add_tagged_attribute(&control(0)), Err(CMCError::ReservedBodyPartID));
    // A number below the largest that is free, and then the next after the largest.
    assert_eq!(builder.add_tagged_attribute(&control(15)), Ok(BodyPartID(15)));
    assert_eq!(builder.add_other_control(&OTHER, &Null), Ok(BodyPartID(41)));
    assert_eq!(builder.add_tagged_attribute(&control(u32::MAX)), Ok(BodyPartID(u32::MAX)));
    assert!(matches!(builder.next_body_part_id(), Err(CMCError::InvalidForCreation(_))));
    assert!(matches!(
        builder.add_other_control(&OTHER, &Null),
        Err(CMCError::InvalidForCreation(_))
    ));
    assert_eq!(builder.add_tagged_attribute(&control(16)), Ok(BodyPartID(16)));

    let request = PKIData::from_der(builder.finish().unwrap()).unwrap();
    let numbers: Vec<_> =
        request.control_sequence.iter().map(|control| control.unwrap().body_part_id.0).collect();
    assert_eq!(numbers, [10, 15, 41, u32::MAX, 16]);
}

/// What is inside a CMS message in BER goes in as it is, and the numbers around it are still
/// read.
#[test]
fn a_builder_takes_a_cms_message_in_ber() {
    let content = [0x24, 0x80, 0x24, 0x80, 0x04, 0x02, 0x01, 0x02, 0, 0, 0, 0];
    let any = decode_from_slice::<Any<'_>>(&content, &Config::BER).unwrap();
    let content_info = ContentInfo { content_type: DATA, content: any };
    let mut scratch = [0u8; 128];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    builder.add_content_info(&content_info).unwrap();
    let message = |id| OtherMsg {
        body_part_id: BodyPartID(id),
        other_msg_type: OTHER,
        other_msg_value: Any::from_der(&[0x05, 0]).unwrap(),
    };
    builder.add_tagged_other_msg(&message(5)).unwrap();
    builder.add_tagged_other_msg(&message(3)).unwrap();
    let ber = builder.finish().unwrap();
    assert!(matches!(PKIData::from_der(ber), Err(CMCError::ASN1(_))));
    let request = PKIData::from_ber_with(ber, &Config::BER).unwrap();
    let Some(BodyPart::ContentInfo(found)) = request.find(BodyPartID(1)).unwrap() else { panic!() };
    assert_eq!(found.content_info.content.contents(), &content[2..10]);
}

/// A part that does not fit is refused, and leaves the message as it was.
#[test]
fn a_builders_scratch_holds_the_message_and_no_less() {
    let build = |scratch: &mut [u8]| -> Result<Vec<u8>, CMCError> {
        let mut builder = PKIDataBuilder::new(scratch);
        builder.add_other_msg(&OTHER, &Null)?;
        builder.add_other_control(&OTHER, &OctetString::new(&[0x5A; 150]))?;
        builder.finish().map(<[u8]>::to_vec)
    };
    let der = build(&mut [0u8; 512]).unwrap();
    for len in 0..der.len() {
        let error = build(&mut vec![0u8; len]).unwrap_err();
        let CMCError::ASN1(error) = error else { panic!("{error:?}") };
        assert!(matches!(error.kind(), ErrorKind::InsufficientSize { .. }), "{error:?}");
    }
    assert_eq!(build(&mut vec![0u8; der.len()]).unwrap(), der);

    let mut scratch = [0u8; 64];
    let mut builder = PKIDataBuilder::new(&mut scratch);
    builder.add_other_control(&OTHER, &Null).unwrap();
    assert!(builder.add_other_msg(&OTHER, &OctetString::new(&[0; 60])).is_err());
    assert_eq!(builder.add_other_msg(&OTHER, &Null), Ok(BodyPartID(2)));
    let request = PKIData::from_der(builder.finish().unwrap()).unwrap();
    assert_eq!((request.control_sequence.len(), request.other_msg_sequence.len()), (1, 1));
}

#[test]
#[cfg(feature = "alloc")]
fn the_allocating_forms_are_the_others() {
    let der = every_part();
    let request = PKIData::from_der(&der).unwrap();
    assert_eq!(request.encode().unwrap(), der);

    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    for part in request.req_sequence.value.iter() {
        builder.add_tagged_request(&part.unwrap()).unwrap();
    }
    for part in request.control_sequence.iter() {
        builder.add_tagged_attribute(&part.unwrap()).unwrap();
    }
    for part in request.other_msg_sequence.iter() {
        builder.add_tagged_other_msg(&part.unwrap()).unwrap();
    }
    for part in request.cms_sequence.iter() {
        builder.add_tagged_content_info(&part.unwrap()).unwrap();
    }
    assert_eq!(builder.finish().unwrap(), der);

    let mut scratch = Vec::new();
    let mut builder = PKIResponseBuilder::new_vec_backed(&mut scratch);
    builder.add_other_control(&OTHER, &Null).unwrap();
    let der = builder.finish().unwrap();
    assert_eq!(PKIResponse::from_der(der).unwrap().encode().unwrap(), der);

    let zero = [TaggedAttribute {
        body_part_id: BodyPartID::CURRENT,
        attr_type: OTHER,
        attr_values: SetOf::from_slice(&[]),
    }];
    let mut response = PKIResponse::from_der(der).unwrap();
    response.control_sequence = SequenceOf::from_slice(&zero);
    assert_eq!(response.encode(), Err(CMCError::ReservedBodyPartID));
    let mut request = PKIData::from_der(&[0x30, 8, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0]).unwrap();
    request.control_sequence = SequenceOf::from_slice(&zero);
    assert_eq!(request.encode(), Err(CMCError::ReservedBodyPartID));

    let path = [BodyPartID(1)];
    let unsigned = CMCUnsignedData {
        body_part_path: BodyPartPath::from_slice(&path),
        identifier: OTHER,
        content: Any::from_der(&[0x05, 0]).unwrap(),
    };
    assert_eq!(unsigned.encode().unwrap(), written(|out| unsigned.encode_out(out)).unwrap());
}

/// What RFC 10002 Section 3.2.1.2.2 forbids in a CRMF request is not put in a message, and is
/// read from one.
#[test]
fn a_crmf_request_is_held_to_the_profile_on_creation() {
    let crmf = from_hex(CERT_REQ_MSG);
    let good = CertReqMsg::from_der(&crmf).unwrap();
    let Some(ProofOfPossession::Signature(signature)) = good.popo.clone() else { panic!() };
    let template = good.cert_template().clone();
    let with_pop = |popo| CertReqMsg { popo, ..good.clone() };

    let mut no_subject = good.clone();
    no_subject.cert_req.value.cert_template.subject = None;
    let mut no_key = good.clone();
    no_key.cert_req.value.cert_template.public_key = None;
    let mut reg_info_scratch = [0u8; 64];
    let mut reg_info = good.clone();
    reg_info.reg_info =
        Some(RegInfoBuilder::new(&mut reg_info_scratch).with_utf8_pairs("a?b%").finish().unwrap());
    let public_key = template.public_key.clone().unwrap();
    let sender = bouncycastle_pkix::x509::GeneralName::DirectoryName(template.subject.unwrap());
    let input = POPOSigningKeyInput {
        auth_info: bouncycastle_pkix::crmf::AuthInfo::Sender(sender),
        public_key,
    };
    let input = WithRaw { value: bouncycastle_pkix::asn1::Implicit(input), raw: &[][..] };
    let input = POPOSigningKey { poposk_input: Some(input), ..signature };
    let encr_cert = || POPOPrivKey::SubsequentMessage(SubsequentMessage::encrCert);
    let refused = [
        no_subject,
        no_key,
        reg_info,
        with_pop(Some(ProofOfPossession::Signature(input))),
        with_pop(Some(ProofOfPossession::KeyEncipherment(encr_cert()))),
        with_pop(Some(ProofOfPossession::KeyAgreement(encr_cert()))),
    ];
    let mut scratch = [0u8; 1024];
    for request in refused {
        let mut builder = PKIDataBuilder::new(&mut scratch);
        let result = builder.add_cert_req_msg(&request);
        assert!(matches!(result, Err(CMCError::InvalidForCreation(_))), "{result:?}");
        let request = TaggedRequest::crm(request);
        let result = builder.add_tagged_request(&request);
        assert!(matches!(result, Err(CMCError::InvalidForCreation(_))), "{result:?}");

        let requests = [request];
        let message = PKIData {
            control_sequence: SequenceOf::from_slice(&[]),
            req_sequence: WithRaw { value: SequenceOf::from_slice(&requests), raw: &[] },
            cms_sequence: SequenceOf::from_slice(&[]),
            other_msg_sequence: SequenceOf::from_slice(&[]),
        };
        let der = written(|out| message.encode_out(out)).unwrap();
        let message = PKIData::from_der(&der).unwrap();
        assert!(message.req_sequence.value.iter().all(|request| request.is_ok()));
    }
    let challenge = POPOPrivKey::SubsequentMessage(SubsequentMessage::challengeResp);
    for popo in [None, Some(ProofOfPossession::KeyEncipherment(challenge))] {
        PKIDataBuilder::new(&mut scratch).add_cert_req_msg(&with_pop(popo)).unwrap();
    }

    // A certReqId that is no BodyPartID.
    let template = good.cert_template().clone();
    let mut der = [0u8; 256];
    let id = Int::new(&[0x01, 0, 0, 0, 0]).unwrap();
    let len = CertReqMsgBuilder::new(id, template).encode_out(None, &mut der).unwrap();
    let request = CertReqMsg::from_der(&der[..len]).unwrap();
    let out_of_range = asn1(ErrorKind::InvalidValue(ValueError::IntegerOutOfRange), 0);
    assert_eq!(PKIDataBuilder::new(&mut scratch).add_cert_req_msg(&request), Err(out_of_range));
}

#[test]
fn a_number_is_in_range() {
    for (id, valid) in [
        (&[0x01][..], true),
        (&[0x00, 0xFF, 0xFF, 0xFF, 0xFF], true),
        (&[0x01, 0, 0, 0, 0], false),
        (&[0xFF], false),
        (&[0x80, 0, 0, 0], false),
        (&[0x00, 0x01], false),
        (&[], false),
    ] {
        let der = pki_data([&raw_control(id), &[], &[], &[]]);
        for config in [Config::DER, Config::BER] {
            let result = PKIData::from_ber_with(&der, &config);
            assert_eq!(result.is_ok(), valid, "{id:02x?}");
            // The offset is the number's.
            if let Err(error) = result {
                let CMCError::ASN1(error) = error else { panic!("{error:?}") };
                assert!(matches!(error.kind(), ErrorKind::InvalidValue(_)), "{error:?}");
                assert_eq!(error.offset(), 8);
            }
        }
    }
    let zero = pki_data([&raw_control(&[0]), &[], &[], &[]]);
    assert_eq!(PKIData::from_der(&zero).unwrap_err(), CMCError::ReservedBodyPartID);
    // 0 may be referred to.
    let path = decode_from_slice::<BodyPartPath<'_>>(&[0x30, 3, 2, 1, 0], &Config::DER).unwrap();
    assert_eq!(path.iter().next().unwrap().unwrap(), BodyPartID::CURRENT);
    assert_eq!((path.len(), path.is_empty()), (1, false));
}

/// A repeated number is found wherever its two parts are, in any order of the numbers, across
/// more numbers than are compared in one pass.
#[test]
fn a_repeated_number_is_found() {
    let orders: [fn(u32) -> u32; 4] = [
        |i| i + 1,
        |i| 4000 - i,
        // Each number once, in no order: 7919 is prime to 4000.
        |i| i * 7919 % 4000 + 1,
        // Largest and smallest in turn.
        |i| if i % 2 == 0 { i + 1 } else { 9000 - i },
    ];
    for order in orders {
        let ids: Vec<u32> = (0..4000).map(order).collect();
        PKIData::from_der(&of_controls(ids.iter().copied())).unwrap();
        for (of, at) in
            [(0, 4000), (3999, 0), (500, 501), (0, 1), (2047, 3700), (2048, 3), (3999, 4000)]
        {
            let mut ids = ids.clone();
            let repeated = ids[of];
            ids.insert(at, repeated);
            let error = PKIData::from_der(&of_controls(ids)).unwrap_err();
            assert_eq!(error, CMCError::RepeatedBodyPartID(BodyPartID(repeated)));
        }
    }
    // Around the numbers one pass holds.
    for count in [1, 2, 2047, 2048, 2049, 4095] {
        PKIData::from_der(&of_controls((1..=count).rev())).unwrap();
        for repeated in [1, count / 2 + 1, count] {
            let der = of_controls((1..=count).rev().chain([repeated]));
            let error = PKIData::from_der(&der).unwrap_err();
            assert_eq!(error, CMCError::RepeatedBodyPartID(BodyPartID(repeated)), "{count}");
        }
    }
}

/// The other data of a message, numbered `ids`.
fn other_msgs(ids: impl IntoIterator<Item = u32>) -> Vec<u8> {
    let part = |id| {
        let control = control(id);
        // The empty SET at the end becomes a NULL.
        [&control[..control.len() - 2], &[0x05, 0x00]].concat()
    };
    ids.into_iter().flat_map(part).collect()
}

/// Sequences in order are merged with each other and with those that are not.
#[test]
fn sequences_in_and_out_of_order_are_checked_together() {
    let message = |controls: &[u32], others: &[u32]| {
        let controls: Vec<u8> = controls.iter().copied().flat_map(control).collect();
        pki_data([&controls, &[], &[], &other_msgs(others.iter().copied())])
    };
    let up: Vec<u32> = (1..=1500).map(|i| 2 * i).collect();
    let down: Vec<u32> = (1..=2500).rev().map(|i| 2 * i + 1).collect();
    for (controls, others) in [(&up, &down), (&down, &up)] {
        PKIData::from_der(&message(controls, others)).unwrap();
        let last = controls.len() - 1;
        for of in [0, 1, last / 2, last.min(2047), last.min(2048), last] {
            for at in [0, others.len() / 2, others.len()] {
                let (mut more, repeated) = (others.clone(), controls[of]);
                more.insert(at, repeated);
                let error = PKIData::from_der(&message(controls, &more)).map(drop).unwrap_err();
                assert_eq!(error, CMCError::RepeatedBodyPartID(BodyPartID(repeated)));
            }
        }
    }
}

/// Each pair of sequences, in a request and in a response.
#[test]
fn a_repeated_number_is_found_across_sequences() {
    let request = [&[0xA2, 8][..], &control(9)[2..8], &[0x05, 0]].concat();
    let content = tlv(0x30, &[&[2, 1, 9][..], &written_value(&data())].concat());
    let message = [&[0x30, 8][..], &control(9)[2..8], &[0x05, 0]].concat();
    let parts = [control(9), request, content, message];
    let repeated = CMCError::RepeatedBodyPartID(BodyPartID(9));
    for first in 0..4 {
        for second in 0..4 {
            let mut sequences = [vec![], vec![], vec![], vec![]];
            sequences[first].extend_from_slice(&parts[first]);
            PKIData::from_der(&pki_data([0, 1, 2, 3].map(|i| &sequences[i][..]))).unwrap();
            sequences[second].extend_from_slice(&parts[second]);
            let der = pki_data([0, 1, 2, 3].map(|i| &sequences[i][..]));
            assert_eq!(PKIData::from_der(&der).unwrap_err(), repeated);
            if first != 1 && second != 1 {
                let response = tlv(0x30, &[0, 2, 3].map(|i| tlv(0x30, &sequences[i])).concat());
                assert_eq!(PKIResponse::from_der(&response).unwrap_err(), repeated);
            }
        }
    }
}

fn written_value<T: Encode>(value: &T) -> Vec<u8> {
    encode_to_slice(value, &mut [0u8; 256]).unwrap().to_vec()
}

/// The sequences that are out of order may have 4096 parts together, and the others any number.
#[test]
fn the_parts_that_are_out_of_order_are_limited() {
    let with_others = |controls: u32, others: u32| {
        let controls: Vec<u8> = (1..=controls).rev().flat_map(control).collect();
        let others = other_msgs((10_001..=10_000 + others).rev());
        PKIData::from_der(&pki_data([&controls, &[], &[], &others])).map(drop)
    };
    for (controls, others) in [(4096, 0), (0, 4096), (4096, 1), (2000, 2096)] {
        with_others(controls, others).unwrap();
    }
    for (controls, others) in [(4097, 0), (0, 4097), (2000, 2097)] {
        assert_eq!(with_others(controls, others), Err(CMCError::TooManyBodyParts));
    }
    let many = of_controls(1..=40_000);
    assert_eq!(PKIData::from_der(&many).unwrap().control_sequence.len(), 40_000);
}

/// What the builder numbers is read, however many parts there are and whatever the order they
/// come in: a control that names every message is added after them, and is encoded before.
#[test]
fn a_large_message_is_built_and_read() {
    for count in [4096, 4097, 16_383, 16_384, 40_000] {
        let mut scratch = vec![0u8; 64 * count as usize + 64];
        let mut builder = PKIDataBuilder::new(&mut scratch);
        let messages: Vec<BodyPartID> =
            (0..count).map(|_| builder.add_content_info(&data()).unwrap()).collect();
        let batch = SequenceOf::from_slice(&messages);
        let control = builder.add_other_control(&oid::ID_CMC_BATCH_REQUESTS, &batch).unwrap();
        assert_eq!(control, BodyPartID(count + 1));
        let der = builder.finish().unwrap();
        let request = PKIData::from_der(der).unwrap();
        assert!(matches!(request.find(control), Ok(Some(BodyPart::Control(_)))));
        assert!(matches!(request.find(BodyPartID(count)), Ok(Some(BodyPart::ContentInfo(_)))));
        PKIData::from_ber_with(der, &Config::BER).unwrap();

        let mut scratch = vec![0u8; 64 * count as usize + 64];
        let mut builder = PKIResponseBuilder::new(&mut scratch);
        for _ in 0..count {
            builder.add_other_msg(&OTHER, &Null).unwrap();
        }
        builder.add_other_control(&OTHER, &Null).unwrap();
        PKIResponse::from_der(builder.finish().unwrap()).unwrap();
    }
}

/// A builder does not finish what a reader would refuse.
#[test]
fn a_builder_refuses_what_a_reader_would() {
    let message = |id| OtherMsg {
        body_part_id: BodyPartID(id),
        other_msg_type: OTHER,
        other_msg_value: Any::from_der(&[0x05, 0]).unwrap(),
    };
    let mut scratch = vec![0u8; 1 << 18];
    for (count, result) in [(4096, Ok(())), (4097, Err(CMCError::TooManyBodyParts))] {
        let mut request = PKIDataBuilder::new(&mut scratch);
        for id in (1..=count).rev() {
            request.add_tagged_other_msg(&message(id)).unwrap();
        }
        assert_eq!(request.finish().map(drop), result);
        let mut response = PKIResponseBuilder::new(&mut scratch);
        for id in (1..=count).rev() {
            response.add_tagged_other_msg(&message(id)).unwrap();
        }
        assert_eq!(response.finish().map(drop), result);
    }
    let mut response = PKIResponseBuilder::new(&mut scratch);
    response.add_tagged_other_msg(&message(7)).unwrap();
    response.add_tagged_other_msg(&message(7)).unwrap();
    assert_eq!(response.finish(), Err(CMCError::RepeatedBodyPartID(BodyPartID(7))));
}

/// The reader for a message whose numbers break the rules: everything in it is there, a
/// number that is repeated names nothing, and it is not written.
#[test]
fn a_message_with_repeated_numbers_is_read_when_asked_for() {
    // 1 is a control and other data, 2 one control, 3 two controls, 6 a control and a CMS
    // message, and 0 a control.
    let controls = [1, 2, 3, 3, 6, 0].into_iter().flat_map(control).collect::<Vec<u8>>();
    let others = other_msgs([1, 4]);
    let content_info = tlv(
        0x30,
        &[&[6, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, 1][..], &[0xA0, 3, 4, 1, 0x5A]]
            .concat(),
    );
    let messages = tlv(0x30, &[&[2, 1, 6][..], &content_info].concat());
    let request = pki_data([&controls, &[], &messages, &others]);
    let response = [tlv(0x30, &controls), tlv(0x30, &messages), tlv(0x30, &others)].concat();
    let response = tlv(0x30, &response);
    assert_eq!(PKIData::from_der(&request).unwrap_err(), CMCError::ReservedBodyPartID);
    assert_eq!(PKIResponse::from_der(&response).unwrap_err(), CMCError::ReservedBodyPartID);
    let repeated = |id| CMCError::RepeatedBodyPartID(BodyPartID(id));
    for config in [Config::DER, Config::BER] {
        let request = PKIData::from_ber_allow_any_body_part_id(&request, &config).unwrap();
        let response = PKIResponse::from_ber_allow_any_body_part_id(&response, &config).unwrap();
        for controls in [&request.control_sequence, &response.control_sequence] {
            let ids: Vec<_> = controls.iter().map(|c| c.unwrap().body_part_id.0).collect();
            assert_eq!(ids, [1, 2, 3, 3, 6, 0]);
        }
        for find in [&(|id| request.find(id)) as &dyn Fn(_) -> _, &|id| response.find(id)] {
            assert!(matches!(find(BodyPartID(0)), Ok(Some(BodyPart::Current))));
            assert_eq!(find(BodyPartID(1)).unwrap_err(), repeated(1));
            assert!(matches!(find(BodyPartID(2)), Ok(Some(BodyPart::Control(_)))));
            assert_eq!(find(BodyPartID(3)).unwrap_err(), repeated(3));
            assert!(matches!(find(BodyPartID(4)), Ok(Some(BodyPart::OtherMsg(_)))));
            assert!(matches!(find(BodyPartID(5)), Ok(None)));
            assert_eq!(find(BodyPartID(6)).unwrap_err(), repeated(6));
        }
        let mut out = [0xFF; 512];
        assert_eq!(request.encode_out(&mut out), Err(CMCError::ReservedBodyPartID));
        assert_eq!(out, [0; 512]);
        out.fill(0xFF);
        assert_eq!(response.encode_out(&mut out), Err(CMCError::ReservedBodyPartID));
        assert_eq!(out, [0; 512]);
    }

    // No limit on the parts out of order, and a message that keeps the rules is as it was.
    let many = of_controls((1..=40_000).rev());
    let request = PKIData::from_ber_allow_any_body_part_id(&many, &Config::BER).unwrap();
    assert!(request.find(BodyPartID(1)).unwrap().is_some());
    assert_eq!(request.encode_out(&mut []), Err(CMCError::TooManyBodyParts));
    let der = every_part();
    let request = PKIData::from_ber_allow_any_body_part_id(&der, &Config::DER).unwrap();
    assert_eq!(written(|out| request.encode_out(out)).unwrap(), der);

    // Everything else is refused as before.
    for refused in [
        pki_data([&raw_control(&[0xFF]), &[], &[], &[]]),
        pki_data([&raw_control(&[1, 0, 0, 0, 0]), &[], &[], &[]]),
        pki_data([&[], &control(1), &[], &[]]),
        [&der[..], &[0, 0]].concat(),
        ber_common::ber_of(&der),
    ] {
        let result = PKIData::from_ber_allow_any_body_part_id(&refused, &Config::DER);
        assert!(matches!(result, Err(CMCError::ASN1(_))));
    }
}

/// A server answers a request that repeats a number: what identifies the exchange is read.
#[test]
fn the_nonce_of_a_request_that_repeats_a_number_is_read() {
    let nonce = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x07, 0x06];
    let nonce = [&[0x02, 0x01, 0x01][..], &nonce, &[0x31, 0x04, 0x04, 0x02, 0x5A, 0xA5]].concat();
    let request = [&[0xA2, 8][..], &control(1)[2..8], &[0x05, 0]].concat();
    let ber = pki_data([&tlv(0x30, &nonce), &request, &[], &[]]);
    let error = PKIData::from_ber_with(&ber, &Config::BER).unwrap_err();
    assert_eq!(error, CMCError::RepeatedBodyPartID(BodyPartID(1)));
    let request = PKIData::from_ber_allow_any_body_part_id(&ber, &Config::BER).unwrap();
    let mut controls = request.control_sequence.iter().map(Result::unwrap);
    let nonce = controls.find(|c| c.attr_type == oid::ID_CMC_SENDER_NONCE).unwrap();
    let value = nonce.attr_values.iter().next().unwrap().unwrap();
    let value = value.decode_as::<OctetString<'_>>(&Config::BER).unwrap();
    assert_eq!(value, OctetString::new(&[0x5A, 0xA5]));
}

/// A part that does not decode is an error where it is read, and its number is still known.
#[test]
fn a_part_that_does_not_decode_is_known_by_its_number() {
    // A tcr whose request is a NULL.
    let tcr = tlv(0xA0, &[0x02, 0x01, 0x07, 0x05, 0x00]);
    let der = pki_data([&control(1), &tcr, &[], &[]]);
    let request = PKIData::from_der(&der).unwrap();
    assert!(request.find(BodyPartID(1)).unwrap().is_some());
    assert!(matches!(request.find(BodyPartID(7)), Err(CMCError::ASN1(_))));
    assert!(matches!(request.find(BodyPartID(8)), Ok(None)));
    assert!(request.req_sequence.value.iter().next().unwrap().is_err());

    // A fourth kind of request, which the CHOICE does not have, and parts out of place.
    let third = tlv(0xA3, &[0x02, 0x01, 0x07, 0x05, 0x00]);
    for sequences in [
        [&[][..], &third, &[], &[]],
        [&[], &control(1), &[], &[]],
        [&tcr, &[], &[], &[]],
        [&[], &[], &tcr, &[]],
        [&[], &[], &[], &tcr],
        [&[], &[], &[], &[0x30, 0x00]],
    ] {
        assert!(matches!(PKIData::from_der(&pki_data(sequences)), Err(CMCError::ASN1(_))));
    }
}

/// `from_der` holds the whole message to DER, and not only what is decoded at once.
#[test]
fn from_der_takes_der_only() {
    let der = every_part();
    PKIData::from_der(&der).unwrap();
    let paths: [&[usize]; 7] = [
        &[],
        &[0],
        // The set of a control's values, a PKCS #10 request, a CRMF request, the content of a
        // CMS message and other data.
        &[0, 0, 2],
        &[1, 0, 1],
        &[1, 1, 0, 1],
        &[2, 0, 1, 1],
        &[3, 0, 2],
    ];
    for path in paths {
        let ber = ber_common::replace_member(&der, path, &ber_common::ber_of);
        assert_ne!(ber, der);
        assert!(matches!(PKIData::from_der(&ber), Err(CMCError::ASN1(_))), "{path:?}");
        let request = PKIData::from_ber_with(&ber, &Config::BER).unwrap();
        assert_eq!(request.control_sequence.len(), 2);
        assert!(request.find(BodyPartID(205)).unwrap().is_some());
    }

    let mut scratch = [0u8; 128];
    let mut builder = PKIResponseBuilder::new(&mut scratch);
    builder.add_other_control(&OTHER, &Null).unwrap();
    let der = builder.finish().unwrap();
    let ber = ber_common::replace_member(der, &[0, 0, 2], &ber_common::ber_of);
    assert!(PKIResponse::from_der(&ber).is_err());
    assert!(PKIResponse::from_ber_with(&ber, &Config::BER).is_ok());
    // A control's values out of order.
    let values = [0x30, 0x0A, 0x02, 0x01, 0x01, 0x06, 0x01, 0x2A, 0x31, 0x04, 0x05, 0, 0x04, 0];
    let unsorted = pki_data([&[&[0x30, 0x0C][..], &values[2..]].concat(), &[], &[], &[]]);
    assert!(matches!(PKIData::from_der(&unsorted), Err(CMCError::ASN1(_))));
    let tolerant = Config::DER.with_tolerances(Tolerances::NONE.with(Tolerance::UnsortedSetOf));
    for config in [Config::BER, tolerant] {
        let request = PKIData::from_ber_with(&unsorted, &config).unwrap();
        let control = request.control_sequence.iter().next().unwrap().unwrap();
        assert_eq!(control.attr_values.len(), 2);
        // Written in DER, a SET has to be in order.
        let Err(CMCError::ASN1(error)) = request.encode_out(&mut [0; 64]) else { panic!() };
        assert_eq!(*error.kind(), ErrorKind::SetOfNotSorted);
    }
}

#[test]
fn unsigned_data_is_read_and_written() {
    let path = [BodyPartID(2), BodyPartID(102)];
    let unsigned = CMCUnsignedData {
        body_part_path: BodyPartPath::from_slice(&path),
        identifier: OTHER,
        content: Any::from_der(&[0x30, 0x03, 0x01, 0x01, 0xFF]).unwrap(),
    };
    let der = written(|out| unsigned.encode_out(out)).unwrap();
    assert_eq!(CMCUnsignedData::from_der(&der).unwrap(), unsigned);
    let ber = ber_common::ber_of(&der);
    assert!(CMCUnsignedData::from_der(&ber).is_err());
    let read = CMCUnsignedData::from_ber_with(&ber, &Config::BER).unwrap();
    assert_eq!(read.body_part_path, unsigned.body_part_path);
    // The content is an open value: held to DER by from_der all the same.
    let ber = ber_common::replace_member(&der, &[2, 0], &|_| vec![0x01, 0x01, 0x01]);
    assert!(CMCUnsignedData::from_der(&ber).is_err());
    CMCUnsignedData::from_ber_with(&ber, &Config::BER).unwrap();

    let empty = CMCUnsignedData { body_part_path: BodyPartPath::from_slice(&[]), ..unsigned };
    assert!(empty.body_part_path.is_empty());
    let mut out = [0xFFu8; 64];
    assert!(matches!(empty.encode_out(&mut out), Err(CMCError::ASN1(_))));
    assert_eq!(out, [0u8; 64]);
}

#[test]
fn a_reference_is_a_number_or_a_path() {
    let path = [BodyPartID(1), BodyPartID(201)];
    for (reference, der) in [
        (BodyPartReference::BodyPartID(BodyPartID(201)), &[0x02, 0x02, 0x00, 0xC9][..]),
        (
            BodyPartReference::BodyPartPath(BodyPartPath::from_slice(&path)),
            &[0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0xC9],
        ),
    ] {
        assert_eq!(written_value(&reference), der);
        assert_eq!(decode_from_slice::<BodyPartReference<'_>>(der, &Config::DER), Ok(reference));
    }
    for refused in [&[0x30, 0x00][..], &[0x04, 0x01, 0x01], &[0x02, 0x01, 0xFF]] {
        assert!(decode_from_slice::<BodyPartReference<'_>>(refused, &Config::DER).is_err());
    }
}

/// Nesting in `cmsSequence` is not walked into by recursion: what is there stays octets, and
/// reading into it stops at the reader's 32 levels.
#[test]
fn deep_nesting_is_refused_or_left_alone() {
    let mut nested = vec![0x05, 0x00];
    for _ in 0..20_000 {
        nested = tlv(0x30, &nested);
    }
    let content_info = [&[0x06, 0x01, 0x2A][..], &tlv(0xA0, &nested)].concat();
    let tagged = tlv(0x30, &[&[2, 1, 1][..], &tlv(0x30, &content_info)].concat());
    let der = pki_data([&[], &[], &tagged, &[]]);
    for config in [Config::DER, Config::BER] {
        let request = PKIData::from_ber_with(&der, &config).unwrap();
        let Some(BodyPart::ContentInfo(found)) = request.find(BodyPartID(1)).unwrap() else {
            panic!()
        };
        assert_eq!(found.content_info.content.raw(), nested);
        let mut reader = found.content_info.content.contents_reader(&config);
        let error = reader.skip_remaining().unwrap_err();
        assert_eq!(*error.kind(), ErrorKind::DepthExceeded);
    }

    // With lengths that are not given, the end of a part is found only by reading into it.
    let mut nested = [0x30, 0x80].repeat(20_000);
    nested.extend([0u8, 0].repeat(20_000));
    let content_info = [&[0x06, 0x01, 0x2A, 0xA0, 0x80][..], &nested, &[0, 0]].concat();
    let tagged = tlv(0x30, &[&[2, 1, 1][..], &tlv(0x30, &content_info)].concat());
    let ber = pki_data([&[], &[], &tagged, &[]]);
    let request = PKIData::from_ber_with(&ber, &Config::BER).unwrap();
    let Err(CMCError::ASN1(error)) = request.find(BodyPartID(1)) else { panic!() };
    assert_eq!(*error.kind(), ErrorKind::DepthExceeded);
}

/// Reads everything a message has, as a receiver would.
fn read_all(ber: &[u8], config: &Config) -> Result<Vec<u8>, CMCError> {
    let request = PKIData::from_ber_with(ber, config)?;
    let mut ids = vec![0, 3, u32::MAX];
    for control in request.control_sequence.iter() {
        let control = control?;
        ids.push(control.body_part_id.0);
        control.attr_values.iter().try_for_each(|value| value.map(drop))?;
    }
    for request in request.req_sequence.value.iter() {
        ids.push(request?.body_part_id()?.0);
    }
    for content_info in request.cms_sequence.iter() {
        ids.push(content_info?.body_part_id.0);
    }
    for message in request.other_msg_sequence.iter() {
        ids.push(message?.body_part_id.0);
    }
    for id in ids.drain(3..) {
        assert!(request.find(BodyPartID(id))?.is_some());
    }
    for id in ids {
        request.find(BodyPartID(id))?;
    }
    written(|out| request.encode_out(out))
}

/// No input makes a reader panic, and what is read under DER is written again as it was.
#[test]
fn changed_and_cut_messages_are_read_or_refused() {
    let der = every_part();
    let ber = ber_common::ber_of(&der);
    assert_eq!(read_all(&der, &Config::DER).unwrap(), der);
    let (mut read, mut refused) = (0, 0);
    for (message, config) in [(&der, Config::DER), (&der, Config::BER), (&ber, Config::BER)] {
        for at in 0..message.len() {
            assert!(read_all(&message[..at], &config).is_err(), "cut at {at}");
            let was = message[at];
            for now in [was ^ 1, was ^ 0x80, was ^ 0x20, was.wrapping_add(1), 0, 0x7F, 0x80, 0xFF] {
                let mut changed = message.clone();
                changed[at] = now;
                match read_all(&changed, &config) {
                    Ok(again) if config == Config::DER => {
                        assert_eq!(again, changed, "{now:02x} at {at}");
                        read += 1;
                    }
                    Ok(_) => read += 1,
                    Err(_) => refused += 1,
                }
            }
        }
        for more in [&[0u8][..], &[0, 0], &[0x30, 0], message] {
            let longer = [&message[..], more].concat();
            let trailing = asn1(ErrorKind::TrailingData, message.len() as u64);
            assert_eq!(read_all(&longer, &config).unwrap_err(), trailing);
        }
    }
    // Most of the message is open values and signatures, which may be anything.
    assert!(read > 1000 && refused > 1000, "{read} read, {refused} refused");
}

/// Octets after the last part, inside the message and inside a part.
#[test]
fn trailing_octets_within_are_refused() {
    let fifth = tlv(0x30, &[0x30, 0].repeat(5));
    assert!(matches!(PKIData::from_der(&fifth), Err(CMCError::ASN1(_))));
    assert!(matches!(PKIData::from_der(&tlv(0x30, &[0x30, 0].repeat(3))), Err(CMCError::ASN1(_))));
    assert!(PKIResponse::from_der(&tlv(0x30, &[0x30, 0].repeat(4))).is_err());
    assert!(PKIResponse::from_der(&tlv(0x30, &[0x30, 0].repeat(2))).is_err());

    let long = tlv(0x30, &[&control(1)[2..], &[0x05, 0x00]].concat());
    let der = pki_data([&long, &[], &[], &[]]);
    let request = PKIData::from_der(&der).unwrap();
    assert!(request.control_sequence.iter().next().unwrap().is_err());
}
