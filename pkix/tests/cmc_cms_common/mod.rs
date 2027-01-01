//! What the tests of CMC's messages in CMS share: P-256 keys, their certificates and the
//! requests for them.
#![allow(dead_code)]

use bouncycastle_core::traits::PublicKey;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Config, encode_to_slice};
use bouncycastle_pkix::cmc::{PKIDataBuilder, PKIResponseBuilder};
use bouncycastle_pkix::cms::{ContentInfo, SignedData, SignerIdentifier};
use bouncycastle_pkix::crmf::{CertReqMsg, CertReqMsgBuilder, CertTemplate};
use bouncycastle_pkix::operator::{ContentSigner, KeySigner};
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, ExtensionsBuilder, NameBuilder, SubjectPublicKeyInfo, Time,
    Validity,
};
use bouncycastle_rng::DefaultRNG;

use bouncycastle_core::traits::KeyPairGenerator;

pub struct Key {
    pub sk: ECDSAPrivateKey<P256, SHA256>,
    point: Vec<u8>,
}

impl Key {
    pub fn new() -> Self {
        let (pk, sk): (ECDSAPublicKey<P256, SHA256>, _) =
            ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
        Key { sk, point: pk.encode().to_vec() }
    }

    pub fn spki(&self) -> SubjectPublicKeyInfo<'_> {
        ec_subject_public_key_info::<P256>(&self.point).unwrap()
    }

    pub fn identifier(&self) -> [u8; 20] {
        self.spki().key_identifier()
    }

    pub fn signer(&self) -> impl ContentSigner + use<'_> {
        KeySigner::new(&self.sk, &mut DefaultRNG::default()).unwrap()
    }

    /// A self-issued certificate for the key, with its subject key identifier.
    pub fn certificate(&self, cn: &str, serial_number: u64) -> Vec<u8> {
        self.certificate_named(cn, serial_number, &self.identifier())
    }

    /// As [`certificate`](Self::certificate), with `identifier` for the key's.
    pub fn certificate_named(&self, cn: &str, serial_number: u64, identifier: &[u8]) -> Vec<u8> {
        let (mut name, mut extensions) = (Vec::new(), Vec::new());
        let name = NameBuilder::new_vec_backed(&mut name).with_common_name(cn).finish().unwrap();
        let validity = Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        };
        let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions)
            .with_subject_key_identifier(identifier)
            .finish()
            .unwrap();
        CertificateBuilder::self_signed(serial_number, name, validity, self.spki())
            .with_extensions(extensions)
            .sign(self.signer())
            .unwrap()
    }

    /// A PKCS #10 request for the key that asks for `identifier`.
    pub fn pkcs10(&self, identifier: Option<&[u8]>) -> Vec<u8> {
        let (mut name, mut extensions, mut attributes) = (Vec::new(), Vec::new(), Vec::new());
        let name = NameBuilder::new_vec_backed(&mut name)
            .with_common_name("client.example.org")
            .finish()
            .unwrap();
        let mut request = CertificationRequestBuilder::new(name, self.spki());
        if let Some(identifier) = identifier {
            let extensions = ExtensionsBuilder::new_vec_backed(&mut extensions)
                .with_subject_key_identifier(identifier)
                .finish()
                .unwrap();
            request =
                request.with_extension_request_vec_backed(&extensions, &mut attributes).unwrap();
        }
        request.sign(self.signer()).unwrap()
    }

    /// A CRMF request numbered `id`, otherwise as [`pkcs10`](Self::pkcs10).
    pub fn crmf(&self, id: i64, identifier: Option<&[u8]>) -> Vec<u8> {
        let (mut name, mut extensions) = (Vec::new(), Vec::new());
        let name = NameBuilder::new_vec_backed(&mut name)
            .with_common_name("client.example.org")
            .finish()
            .unwrap();
        let mut template = CertTemplate::new();
        template.subject = Some(name);
        template.public_key = Some(self.spki());
        if let Some(identifier) = identifier {
            template.extensions = Some(
                ExtensionsBuilder::new_vec_backed(&mut extensions)
                    .with_subject_key_identifier(identifier)
                    .finish()
                    .unwrap(),
            );
        }
        let id = id.to_be_bytes();
        let start = id.iter().position(|b| *b != 0).unwrap();
        let id = bouncycastle_pkix::asn1::Int::new(&id[start..]).unwrap();
        CertReqMsgBuilder::new(id, template).sign(self.signer()).unwrap()
    }
}

/// A `PKIData` of the PKCS #10 `requests`, numbered from 1, and the CRMF ones after them.
pub fn pki_data(requests: &[&[u8]], crmf: &[&[u8]]) -> Vec<u8> {
    let mut scratch = Vec::new();
    let mut builder = PKIDataBuilder::new_vec_backed(&mut scratch);
    for request in requests {
        let request = CertificationRequest::from_der(request).unwrap();
        builder.add_certification_request(&request).unwrap();
    }
    for request in crmf {
        builder.add_cert_req_msg(&CertReqMsg::from_der(request).unwrap()).unwrap();
    }
    builder.finish().unwrap().to_vec()
}

/// A `PKIResponse` whose transaction identifier is 7.
pub fn pki_response() -> Vec<u8> {
    pki_response_to(7)
}

/// A `PKIResponse` whose transaction identifier is `transaction`, under 128.
pub fn pki_response_to(transaction: u8) -> Vec<u8> {
    use bouncycastle_pkix::asn1::Int;
    use bouncycastle_pkix::cmc::TransactionId;
    let mut scratch = Vec::new();
    let mut builder = PKIResponseBuilder::new_vec_backed(&mut scratch);
    builder.add_control(&TransactionId(Int::new(&[transaction]).unwrap())).unwrap();
    builder.finish().unwrap().to_vec()
}

pub fn signed_data<'a>(message: &'a [u8], scratch: &'a mut Vec<u8>) -> SignedData<'a> {
    ContentInfo::from_ber_vec_backed(message, scratch).unwrap().signed_data().unwrap()
}

pub fn by_name<'a>(certificate: &Certificate<'a>) -> SignerIdentifier<'a> {
    SignerIdentifier::from_certificate(certificate)
}

pub fn by_key<'a>(certificate: &Certificate<'a>) -> SignerIdentifier<'a> {
    SignerIdentifier::from_certificate_key_identifier(certificate).unwrap().unwrap()
}

/// The DER of `value`.
pub fn der<T: bouncycastle_pkix::asn1::Encode>(value: &T) -> Vec<u8> {
    let mut out = vec![0u8; 8192];
    encode_to_slice(value, &mut out).unwrap().to_vec()
}

/// `message`, whose content is one OCTET STRING, in BER: the lengths around the content
/// indefinite and the content in two segments.
pub fn in_segments(message: &[u8], content: &[u8]) -> Vec<u8> {
    fn walk(der: &[u8], content: &[u8]) -> Vec<u8> {
        let config = Config::BER;
        let mut reader = bouncycastle_pkix::asn1::SliceReader::new(der, &config);
        let any = reader.read::<bouncycastle_pkix::asn1::Any<'_>>().unwrap();
        let (len, rest) = (any.raw().len(), &der[any.raw().len()..]);
        let value = any.contents();
        let mut out = if der[0] == 0x04 && value == content {
            let (front, back) = value.split_at(value.len() / 2);
            let mut out = vec![0x24, 0x80];
            for half in [front, back] {
                let n = u16::try_from(half.len()).unwrap().to_be_bytes();
                out.extend([0x04, 0x82, n[0], n[1]]);
                out.extend(half);
            }
            out.extend([0, 0]);
            out
        } else if der[0] & 0x20 != 0 && value.windows(content.len()).any(|window| window == content)
        {
            let mut out = vec![der[0], 0x80];
            out.extend(walk(value, content));
            out.extend([0, 0]);
            out
        } else {
            der[..len].to_vec()
        };
        if !rest.is_empty() {
            out.extend(walk(rest, content));
        }
        out
    }
    walk(message, content)
}
