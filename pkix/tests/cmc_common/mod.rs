//! What the tests of `cmc` share: requests to put in a message, and each structure read and
//! written again.
#![allow(dead_code)]

use bouncycastle_pkix::asn1::{
    Any, Config, Decode, Encode, SetOf, decode_from_slice, encode_to_slice,
};
use bouncycastle_pkix::cmc::*;

/// A PKCS #10 request of `CmcInterop.java`'s, for CN=pkcs10.example.org and an Ed25519 key.
pub const PKCS10: &str = concat!(
    "30819c3050020100301d311b301906035504030c12706b637331302e6578616d706c652e6f7267302a300506",
    "032b657003210003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8a000300506",
    "032b657003410087708f1031e5428a97e3df206d34f6454f3cc1bb308ec29d6e71127922982fc80b22fd69a5",
    "86e0534eeab5a85fe0d56c22022247a509838ffc15433115399302",
);

/// A CRMF request of `CmcInterop.java`'s, with the `certReqId` 201.
pub const CERT_REQ_MSG: &str = concat!(
    "30819f3051020200c9304ba51d301b3119301706035504030c1063726d662e6578616d706c652e6f7267a62a",
    "300506032b657003210003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8a14a",
    "300506032b65700341001cfed37e66275197a514a246a0a7e67a3c812a940735bc1d69e317fea9a62430ef88",
    "47ce6088dc539e0dc8b9171fff3fc186d532d7bb670adb966fe99ce41504",
);

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// `encode_out`'s result, from a buffer that holds no zeros before.
pub fn written(
    encode_out: impl FnOnce(&mut [u8]) -> Result<usize, CMCError>,
) -> Result<Vec<u8>, CMCError> {
    let mut out = vec![0xFF; 4096];
    let len = encode_out(&mut out)?;
    assert!(out[len..].iter().all(|b| *b == 0));
    out.truncate(len);
    Ok(out)
}

fn typed<'a, T: Decode<'a> + Encode>(der: &'a [u8]) -> Result<Vec<u8>, CMCError> {
    let value = decode_from_slice::<T>(der, &Config::DER)?;
    let mut out = vec![0u8; 4096];
    Ok(encode_to_slice(&value, &mut out)?.to_vec())
}

/// What a control goes through as its type `T`: its value read and written, and the control
/// added to each message and found in it, or refused where RFC 10002 does not allow it.
fn control_again<'a, T: Control<'a> + Encode>(
    control: &TaggedAttribute<'a>,
) -> Result<Option<Vec<u8>>, CMCError> {
    let Some(value) = control.value::<T>()? else { return Ok(None) };
    let mut out = vec![0u8; 4096];
    let encoded = encode_to_slice(&value, &mut out)?.to_vec();

    let (in_data, in_response) = match control.attr_type.arcs().last() {
        Some(33 | 36) => (false, false),
        Some(35) => (true, false),
        Some(37) => (false, true),
        _ => (true, true),
    };
    let (mut data, mut response) = ([0u8; 4096], [0u8; 4096]);
    let mut builder = PKIDataBuilder::new(&mut data);
    assert_eq!(builder.add_control(&value).is_ok(), in_data, "{:?}", control.attr_type);
    let message = PKIData::from_der(builder.finish()?)?;
    let found = message.control_sequence.iter().next().transpose()?;
    assert_eq!(found.map(|c| value_of(&c)), in_data.then(|| encoded.clone()));
    let mut builder = PKIResponseBuilder::new(&mut response);
    assert_eq!(builder.add_control(&value).is_ok(), in_response, "{:?}", control.attr_type);
    let message = PKIResponse::from_der(builder.finish()?)?;
    let found = message.control_sequence.iter().next().transpose()?;
    assert_eq!(found.map(|c| value_of(&c)), in_response.then(|| encoded.clone()));
    Ok(Some(encoded))
}

/// As `control_again`, for a type that is only read.
fn control_read<'a, T: Control<'a>>(
    control: &TaggedAttribute<'a>,
) -> Result<Option<Vec<u8>>, CMCError> {
    Ok(control.value::<T>()?.map(|_| value_of(control)))
}

/// The octets of a control's one value.
fn value_of(control: &TaggedAttribute<'_>) -> Vec<u8> {
    control.attr_values.iter().next().unwrap().unwrap().raw().to_vec()
}

/// Reads and writes a control as the type it has of all those there are.
fn control(der: &[u8]) -> Result<Vec<u8>, CMCError> {
    let control = decode_from_slice::<TaggedAttribute<'_>>(der, &Config::DER)?;
    let mut found = Vec::new();
    macro_rules! try_as {
        ($again:ident: $($control:ident)*) => { $(found.extend($again::<$control>(&control)?);)* };
    }
    try_as!(control_again:
        CMCStatusInfo Identification DataReturn TransactionId SenderNonce RecipientNonce
        AddExtensions EncryptedPOP DecryptedPOP LraPopWitness GetCert GetCRL RevokeRequest RegInfo
        ResponseInfo QueryPending PopLinkRandom CMCCertId CMCStatusInfoV2 PublishTrustAnchors
        AuthPublish BatchRequests BatchResponses CMCPublicationInfo ModCertTemplate
        ControlsProcessed PopLinkWitnessV2 IdentityProofV2 RaIdentityWitness ChangeSubjectName
        ResponseBody);
    try_as!(control_read: IdentityProof PopLinkWitness);
    let [value] = &found[..] else { panic!("{} types for {:?}", found.len(), control.attr_type) };
    let values = [Any::from_der(value)?];
    let control = TaggedAttribute { attr_values: SetOf::from_slice(&values), ..control.clone() };
    let mut out = vec![0u8; 4096];
    Ok(encode_to_slice(&control, &mut out)?.to_vec())
}

/// Reads `der` as the structure RFC 10002 calls `structure`, and writes what was read.
pub fn reencode(structure: &str, der: &[u8]) -> Result<Vec<u8>, CMCError> {
    match structure {
        "Control" => control(der),
        "BodyPartID" => typed::<BodyPartID>(der),
        "BodyPartPath" => typed::<BodyPartPath<'_>>(der),
        "BodyPartReference" => typed::<BodyPartReference<'_>>(der),
        "TaggedAttribute" => typed::<TaggedAttribute<'_>>(der),
        "TaggedCertificationRequest" => typed::<TaggedCertificationRequest<'_>>(der),
        "TaggedRequest" => typed::<TaggedRequest<'_>>(der),
        "TaggedContentInfo" => typed::<TaggedContentInfo<'_>>(der),
        "OtherMsg" => typed::<OtherMsg<'_>>(der),
        "CMCUnsignedData" => {
            let value = CMCUnsignedData::from_der(der)?;
            written(|out| value.encode_out(out))
        }
        "PKIData" => {
            let value = PKIData::from_der(der)?;
            written(|out| value.encode_out(out))
        }
        "PKIResponse" => {
            let value = PKIResponse::from_der(der)?;
            written(|out| value.encode_out(out))
        }
        other => panic!("no structure {other}"),
    }
}

/// The errors of the encodings `CmcInterop.java` makes that RFC 10002 does not allow, by the
/// name it gives them: the structure or the control, a hyphen and what is wrong.
pub fn refusal(name: &str) -> CMCError {
    use bouncycastle_pkix::asn1::{Error, ErrorKind, Tag, ValueError};
    let asn1 = |kind, offset| CMCError::ASN1(Error::new(kind, offset));
    let value =
        |kind, offset| CMCError::InvalidControlValue(BodyPartID(100), Error::new(kind, offset));
    let out_of_range = ErrorKind::InvalidValue(ValueError::IntegerOutOfRange);
    match name {
        "BodyPartPath-empty" => asn1(ErrorKind::ConstraintViolated, 0),
        "CMCUnsignedData-empty-path" => asn1(ErrorKind::ConstraintViolated, 2),
        "PKIData-repeated-in-a-sequence" | "PKIData-repeated-across-sequences" => {
            CMCError::RepeatedBodyPartID(BodyPartID(103))
        }
        "PKIData-repeated-certReqId" => CMCError::RepeatedBodyPartID(BodyPartID(201)),
        "PKIData-numbered-0" | "PKIResponse-numbered-0" => CMCError::ReservedBodyPartID,
        "PKIData-certReqId-out-of-range" => asn1(out_of_range, 15),
        "PKIData-certReqId-negative" => asn1(out_of_range, 15),
        "PKIResponse-repeated" => CMCError::RepeatedBodyPartID(BodyPartID(104)),
        // A control numbered 100, whose value starts at 17: after two headers, the number and
        // the type. At 30 is the identifier where a PendInfo has its token.
        "statusInfo-extended" => {
            let (expected, found) = (Some(Tag::OCTET_STRING), Tag::OBJECT_IDENTIFIER);
            value(ErrorKind::UnexpectedTag { expected, found }, 30)
        }
        "statusInfoV2-no-parts" | "statusInfo-no-parts" => value(ErrorKind::ConstraintViolated, 22),
        "controlProcessed-no-parts" | "modCertTemplate-no-path" => {
            value(ErrorKind::ConstraintViolated, 19)
        }
        "batchRequests-no-parts" | "raIdentityWitness-no-path" | "changeSubjectName-neither" => {
            value(ErrorKind::ConstraintViolated, 17)
        }
        "changeSubjectName-empty-subjectAlt" => value(ErrorKind::ConstraintViolated, 19),
        "changeSubjectName-empty-untagged-subjectAlt" => value(ErrorKind::ConstraintViolated, 47),
        "modCertTemplate-no-requests" => value(ErrorKind::ConstraintViolated, 24),
        "modCertTemplate-replace-encoded" => value(ErrorKind::DefaultValueEncoded, 31),
        "authData-out-of-range" => value(out_of_range, 19),
        "senderNonce-no-values" | "senderNonce-two-values" => {
            CMCError::ControlValueCount(BodyPartID(100))
        }
        other => panic!("no refusal {other}"),
    }
}
