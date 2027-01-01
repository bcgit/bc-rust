//! What the tests of `cmc` share: requests to put in a message, and each structure read and
//! written again.
#![allow(dead_code)]

use bouncycastle_pkix::asn1::{Config, Decode, Encode, decode_from_slice, encode_to_slice};
use bouncycastle_pkix::cmc::{
    BodyPartID, BodyPartPath, BodyPartReference, CMCError, CMCUnsignedData, OtherMsg, PKIData,
    PKIResponse, TaggedAttribute, TaggedCertificationRequest, TaggedContentInfo, TaggedRequest,
};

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

/// Reads `der` as the structure RFC 10002 calls `structure`, and writes what was read.
pub fn reencode(structure: &str, der: &[u8]) -> Result<Vec<u8>, CMCError> {
    match structure {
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
/// name it gives them: the structure, a hyphen and what is wrong.
pub fn refusal(name: &str) -> CMCError {
    use bouncycastle_pkix::asn1::{Error, ErrorKind, ValueError};
    let asn1 = |kind, offset| CMCError::ASN1(Error::new(kind, offset));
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
        other => panic!("no refusal {other}"),
    }
}
