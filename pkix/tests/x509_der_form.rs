//! A reader under DER holds the signed part of a certificate, a CRL or a request to the
//! DER form, in a member that is not read as it is decoded as much as in one that is: a
//! length that is not minimal (X.690 (02/2021) 10.1) or not definite, a string in segments
//! (10.2), the members of a SET OF out of order (11.6) and a BOOLEAN that is true in an
//! octet other than `FF` (11.1: "its single contents octet shall have all eight bits set to
//! one", where BER has "any non-zero value, as a sender's option", 8.2.2) are refused by
//! `from_der`. A BER reader takes each, and the signature is verified over the DER form of
//! what it read. An extension's value "contains the DER encoding of an ASN.1 value" (RFC
//! 5280 Section 4.1) however the certificate was read, and is refused where it is read as
//! its type.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Config, Error, ErrorKind, Int, UTF8String, ValueError, definite_len,
};
use bouncycastle_pkix::cmp::{CMPError, PKIBody, PKIHeader, PKIMessage, PKIMessageBuilder, Pvno};
use bouncycastle_pkix::cms::{ContentInfo, SignedDataBuilder, SignerIdentifier};
use bouncycastle_pkix::crmf::{
    CRMFError, CertReqMessages, CertReqMsg, CertReqMsgBuilder, CertTemplate,
};
use bouncycastle_pkix::operator::oid::ID_SHA256;
use bouncycastle_pkix::operator::{DeterministicKeySigner, KeyVerifierProvider};
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
use bouncycastle_pkix::tsp::{MessageImprint, TSPError, TimeStampReq};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::oid::{ID_AT_COMMON_NAME, ID_AT_ORGANIZATION_NAME};
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, BasicConstraints, CRLBuilder, Certificate, CertificateBuilder,
    CertificateList, Extensions, ExtensionsBuilder, GeneralName, IssuingDistributionPoint,
    KeyUsage, NameBuilder, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

type Key = ECDSAPrivateKey<P256, SHA256>;
type PublicKeyOf = ECDSAPublicKey<P256, SHA256>;

/// `critical TRUE` of the basicConstraints extension, after its identifier, 2.5.29.19.
const BASIC_CONSTRAINTS_CRITICAL: (&[u8], usize) =
    (&[0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF], 5);
/// `cA TRUE` in the basicConstraints extension's value, after the extension's `critical`.
const BASIC_CONSTRAINTS_CA: (&[u8], usize) =
    (&[0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF], 10);
/// `critical TRUE` of the keyUsage extension, after its identifier, 2.5.29.15.
const KEY_USAGE_CRITICAL: (&[u8], usize) = (&[0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF], 5);
/// `critical TRUE` of the issuingDistributionPoint extension, after its identifier,
/// 2.5.29.28.
const ISSUING_POINT_CRITICAL: (&[u8], usize) =
    (&[0x06, 0x03, 0x55, 0x1D, 0x1C, 0x01, 0x01, 0xFF], 5);
/// `onlyContainsUserCerts [1] TRUE` in the issuingDistributionPoint extension's value.
const ISSUING_POINT_USER_CERTS: (&[u8], usize) =
    (&[0x55, 0x1D, 0x1C, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x81, 0x01, 0xFF], 10);

/// The octets, other than `FF`, that are TRUE under BER.
const TRUE_IN_BER: [u8; 5] = [0xFE, 0x01, 0x80, 0x7F, 0x55];

/// Where in `encoding` the BOOLEAN that `find` names begins: the one place its octets are,
/// and the BOOLEAN's offset in them.
fn boolean_at(encoding: &[u8], find: (&[u8], usize)) -> usize {
    let (octets, offset) = find;
    let mut found = encoding.windows(octets.len()).enumerate().filter(|(_, w)| *w == octets);
    let (at, _) = found.next().expect("the BOOLEAN is in the encoding");
    assert!(found.next().is_none(), "the BOOLEAN is in the encoding once");
    assert_eq!(encoding[at + offset..at + offset + 3], [encoding[at + offset], 0x01, 0xFF]);
    at + offset
}

/// The length of the header of `tlv` and of its contents.
fn lengths(tlv: &[u8]) -> (usize, usize) {
    match tlv[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(tlv[2])),
        0x82 => (4, usize::from(tlv[2]) << 8 | usize::from(tlv[3])),
        other => panic!("length octet {other:02x}"),
    }
}

/// A TLV of `tag` over `contents`, its length as DER has it.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    match len {
        0..0x80 => out.push(len as u8),
        0x80..0x100 => out.extend([0x81, len as u8]),
        _ => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(contents);
    out
}

/// `der`, one TLV that begins `base` octets into the whole, with the value that begins at
/// `at` replaced by `value`, and the length of everything that holds it, an OCTET STRING
/// as much as a constructed value, written again.
fn with_value(der: &[u8], base: usize, at: usize, value: &[u8]) -> Vec<u8> {
    let (header, len) = lengths(der);
    assert_eq!(der.len(), header + len);
    if base == at {
        return value.to_vec();
    }
    let mut out = Vec::new();
    let mut offset = header;
    while offset < der.len() {
        let (member_header, member_len) = lengths(&der[offset..]);
        let member = &der[offset..offset + member_header + member_len];
        if (base + offset..base + offset + member.len()).contains(&at) {
            out.extend(with_value(member, base + offset, at, value));
        } else {
            out.extend_from_slice(member);
        }
        offset += member.len();
    }
    tlv(der[0], &out)
}

/// `der` with the contents of the BOOLEAN that `find` names replaced by `contents`.
fn with_boolean(der: &[u8], find: (&[u8], usize), contents: &[u8]) -> Vec<u8> {
    let at = boolean_at(der, find);
    let changed = with_value(der, 0, at, &tlv(der[at], contents));
    assert_eq!(changed.len(), der.len() + contents.len() - 1);
    changed
}

/// Whether `error` is for a value of the kind `value`.
fn is_value_error(error: &Error, value: &ValueError) -> bool {
    matches!(error.kind(), ErrorKind::InvalidValue(found) if found == value)
}

#[track_caller]
fn assert_pkix_refusal<T: core::fmt::Debug>(result: Result<T, PKIXError>, value: ValueError) {
    match result {
        Err(PKIXError::ASN1(error)) if is_value_error(&error, &value) => {}
        other => panic!("expected {value:?}, found {other:?}"),
    }
}

/// The name of the issuer and the subject: one relative distinguished name of two
/// attributes, CN "b" (2.5.4.3) and O "a" (2.5.4.10), which DER has in that order.
fn name() -> [AttributeTypeAndValue<'static>; 2] {
    [
        AttributeTypeAndValue::new(ID_AT_COMMON_NAME, UTF8String::new("b")),
        AttributeTypeAndValue::new(ID_AT_ORGANIZATION_NAME, UTF8String::new("a")),
    ]
}
const CN: [u8; 10] = [0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, b'b'];
const O: [u8; 10] = [0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x01, b'a'];

/// A self-signed CA certificate with two critical extensions: basicConstraints, whose
/// value holds a TRUE of its own, and keyUsage.
fn certificate(sk: &Key, pk: &PublicKeyOf) -> Vec<u8> {
    let point = pk.encode();
    let mut scratch = [0u8; 64];
    let name = NameBuilder::new(&mut scratch).with_rdns(&name()).finish().unwrap();
    let validity = Validity {
        not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        not_after: Time::new(2027, 1, 1, 0, 0, 0).unwrap(),
    };
    let mut extensions = [0u8; 64];
    let extensions = ExtensionsBuilder::new(&mut extensions)
        .with_basic_constraints(true, BasicConstraints::ca())
        .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
        .finish()
        .unwrap();
    let spki = ec_subject_public_key_info::<P256>(&point).unwrap();
    let mut out = [0u8; 512];
    let len = CertificateBuilder::self_signed(Int::new(&[7]).unwrap(), name, validity, spki)
        .with_extensions(extensions)
        .sign_out(DeterministicKeySigner::new(sk).unwrap(), &mut out)
        .unwrap();
    out[..len].to_vec()
}

/// A signed-data message that carries the certificate `der`.
fn message(der: &[u8], sk: &Key) -> Vec<u8> {
    let certificate = Certificate::from_der(der).unwrap();
    let carried = [certificate.clone()];
    let mut scratch = Vec::new();
    let mut builder =
        SignedDataBuilder::new_vec_backed(b"content", &mut scratch).with_certificates(&carried);
    builder
        .add_signer(
            &SignerIdentifier::from_certificate(&certificate),
            DeterministicKeySigner::new(sk).unwrap(),
        )
        .unwrap();
    builder.finish().unwrap()
}

/// A CRL with a critical issuingDistributionPoint whose value is
/// `onlyContainsUserCerts [1] TRUE`.
fn crl(sk: &Key) -> Vec<u8> {
    let mut scratch = [0u8; 64];
    let issuer = NameBuilder::new(&mut scratch).with_rdns(&name()).finish().unwrap();
    let point = IssuingDistributionPoint {
        distribution_point: None,
        only_contains_user_certs: true,
        only_contains_ca_certs: false,
        only_some_reasons: None,
        indirect_crl: false,
        only_contains_attribute_certs: false,
    };
    let mut extensions = [0u8; 64];
    let extensions = ExtensionsBuilder::new(&mut extensions)
        .with_issuing_distribution_point(&point)
        .finish()
        .unwrap();
    let mut out = [0u8; 512];
    let len = CRLBuilder::new(issuer, Time::new(2026, 12, 10, 13, 27, 4).unwrap())
        .with_extensions(extensions)
        .sign_out(DeterministicKeySigner::new(sk).unwrap(), &mut out)
        .unwrap();
    out[..len].to_vec()
}

fn keys() -> (PublicKeyOf, Key, PublicKeyOf) {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let (other, _) = Key::generate(&mut rng).unwrap();
    (pk, sk, other)
}

/// The certificate as it was built reads either way, and verifies.
#[test]
fn the_certificate_as_built_is_read_and_verifies() {
    let (pk, sk, other) = keys();
    let der = certificate(&sk, &pk);
    for read in [
        Certificate::from_der(&der).unwrap(),
        Certificate::from_ber(&der, &mut []).unwrap(),
        Certificate::from_ber_with(&der, &Config::BER).unwrap(),
    ] {
        read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
        let wrong = read.verify_signature(&KeyVerifierProvider::new(&other));
        assert!(matches!(wrong, Err(PKIXError::Signature(_))), "{wrong:?}");
        assert!(read.extensions().unwrap().basic_constraints().unwrap().unwrap().is_ca());
    }
}

/// An extension's `critical`, true in an octet that is not `FF`: `from_der` refuses the
/// certificate, and a BER reader reads it and verifies it over its DER form.
#[test]
fn a_critical_that_is_not_ff_is_refused_under_der_and_verifies_under_ber() {
    let (pk, sk, other) = keys();
    let der = certificate(&sk, &pk);
    for find in [BASIC_CONSTRAINTS_CRITICAL, KEY_USAGE_CRITICAL] {
        let at = boolean_at(&der, find);
        for octet in TRUE_IN_BER {
            let mut changed = der.clone();
            changed[at + 2] = octet;
            assert_eq!(changed, with_boolean(&der, find, &[octet]));
            assert_pkix_refusal(Certificate::from_der(&changed), ValueError::BooleanNotDER);
            assert_pkix_refusal(
                Certificate::from_ber_with(&changed, &Config::DER),
                ValueError::BooleanNotDER,
            );

            let mut scratch = Vec::new();
            for read in [
                Certificate::from_ber_with(&changed, &Config::BER).unwrap(),
                Certificate::from_ber(&changed, &mut []).unwrap(),
                Certificate::from_ber_vec_backed(&changed, &mut scratch).unwrap(),
            ] {
                assert_eq!(read.tbs_raw()[at - 4..at - 4 + 3], [0x01, 0x01, octet]);
                let extensions = read.extensions().unwrap();
                assert!(extensions.iter().all(|extension| extension.unwrap().critical));
                assert!(extensions.basic_constraints().unwrap().unwrap().is_ca());
                read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
                let wrong = read.verify_signature(&KeyVerifierProvider::new(&other));
                assert!(matches!(wrong, Err(PKIXError::Signature(_))), "{wrong:?}");
            }
        }
        // FALSE where the issuer signed TRUE is another value, and does not verify.
        let mut cleared = der.clone();
        cleared[at + 2] = 0x00;
        let read = Certificate::from_ber_with(&cleared, &Config::BER).unwrap();
        let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
        assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
    }
}

/// `cA` in the basicConstraints value, true in an octet that is not `FF`. The value is an
/// OCTET STRING's contents, kept as they were read, so the certificate is read under either
/// rules, its signature does not verify, and the value is refused when it is read as a
/// `BasicConstraints`, which is under DER whichever way the certificate was read.
#[test]
fn a_ca_that_is_not_ff_is_refused_where_the_value_is_read() {
    let (pk, sk, _) = keys();
    let der = certificate(&sk, &pk);
    let at = boolean_at(&der, BASIC_CONSTRAINTS_CA);
    for octet in TRUE_IN_BER {
        let mut changed = der.clone();
        changed[at + 2] = octet;
        for read in [
            Certificate::from_der(&changed).unwrap(),
            Certificate::from_ber_with(&changed, &Config::BER).unwrap(),
            Certificate::from_ber(&changed, &mut []).unwrap(),
        ] {
            let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
            assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
            let extensions = read.extensions().unwrap();
            assert_pkix_refusal(extensions.basic_constraints(), ValueError::BooleanNotDER);
        }
    }
}

/// The same `cA` in a certificate that a signed-data message carries, which is read under
/// BER: the certificate is read from the message, does not verify, and its basicConstraints
/// value is refused.
#[test]
fn a_ca_that_is_not_ff_in_signed_data_is_refused_where_the_value_is_read() {
    let (pk, sk, _) = keys();
    let der = certificate(&sk, &pk);
    let message = message(&der, &sk);

    let at = boolean_at(&message, BASIC_CONSTRAINTS_CA);
    for octet in TRUE_IN_BER {
        let mut changed = message.clone();
        changed[at + 2] = octet;
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(&changed, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        let carried = signed.certificates().next().unwrap().unwrap();
        let refused = carried.verify_signature(&KeyVerifierProvider::new(&pk));
        assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
        let extensions = carried.extensions().unwrap();
        assert_pkix_refusal(extensions.basic_constraints(), ValueError::BooleanNotDER);
    }
}

/// The extension of `extensions` that does not decode, and why.
fn undecoded(extensions: &Extensions<'_>) -> Result<(), PKIXError> {
    extensions.iter().try_for_each(|extension| extension.map(drop)).map_err(PKIXError::from)
}

/// "The contents octets shall consist of a single octet" (X.690 8.2.1) is BER's rule as
/// well, so a BOOLEAN of no octets or of two is read by nothing. An extension is held as
/// it is until it is asked for, under either rules, and is refused then; the certificate,
/// another value than the one signed, does not verify. In an extension's value it is
/// refused where the value is read.
#[test]
fn a_boolean_of_another_length_is_refused_where_it_is_read() {
    let (pk, sk, _) = keys();
    let der = certificate(&sk, &pk);
    let message = message(&der, &sk);
    for contents in [&[][..], &[0xFF, 0xFF], &[0x00, 0xFF], &[0xFE, 0xFE]] {
        for find in [BASIC_CONSTRAINTS_CRITICAL, KEY_USAGE_CRITICAL] {
            let changed = with_boolean(&der, find, contents);
            for read in [
                Certificate::from_der(&changed).unwrap(),
                Certificate::from_ber_with(&changed, &Config::BER).unwrap(),
                Certificate::from_ber(&changed, &mut []).unwrap(),
            ] {
                assert_pkix_refusal(
                    undecoded(read.extensions().unwrap()),
                    ValueError::BooleanLength,
                );
                let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
                assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
            }

            let changed = with_boolean(&message, find, contents);
            let mut scratch = Vec::new();
            let info = ContentInfo::from_ber_vec_backed(&changed, &mut scratch).unwrap();
            let signed = info.signed_data().unwrap();
            let carried = signed.certificates().next().unwrap().unwrap();
            assert_pkix_refusal(
                undecoded(carried.extensions().unwrap()),
                ValueError::BooleanLength,
            );
            let refused = carried.verify_signature(&KeyVerifierProvider::new(&pk));
            assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
        }

        let changed = with_boolean(&der, BASIC_CONSTRAINTS_CA, contents);
        for read in [
            Certificate::from_der(&changed).unwrap(),
            Certificate::from_ber_with(&changed, &Config::BER).unwrap(),
        ] {
            let extensions = read.extensions().unwrap();
            assert_pkix_refusal(extensions.basic_constraints(), ValueError::BooleanLength);
            let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
            assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
        }
    }
}

/// A CRL's issuingDistributionPoint: `onlyContainsUserCerts`, a BOOLEAN under an IMPLICIT
/// tag in the extension's value, and the extension's `critical` of another length.
#[test]
fn a_crl_with_a_boolean_that_is_not_ff() {
    let (pk, sk, _) = keys();
    let der = crl(&sk);
    let read = CertificateList::from_der(&der).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    let extensions = read.tbs().crl_extensions.as_ref().unwrap();
    assert!(extensions.issuing_distribution_point().unwrap().unwrap().only_contains_user_certs);

    for octet in TRUE_IN_BER {
        let changed = with_boolean(&der, ISSUING_POINT_USER_CERTS, &[octet]);
        for read in [
            CertificateList::from_der(&changed).unwrap(),
            CertificateList::from_ber_with(&changed, &Config::BER).unwrap(),
        ] {
            let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
            assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
            let extensions = read.tbs().crl_extensions.as_ref().unwrap();
            assert_pkix_refusal(extensions.issuing_distribution_point(), ValueError::BooleanNotDER);
        }
    }

    for contents in [&[][..], &[0xFF, 0xFF]] {
        let changed = with_boolean(&der, ISSUING_POINT_CRITICAL, contents);
        for read in [
            CertificateList::from_der(&changed).unwrap(),
            CertificateList::from_ber_with(&changed, &Config::BER).unwrap(),
        ] {
            let extensions = read.tbs().crl_extensions.as_ref().unwrap();
            assert_pkix_refusal(undecoded(extensions), ValueError::BooleanLength);
        }
        let changed = with_boolean(&der, ISSUING_POINT_USER_CERTS, contents);
        let read = CertificateList::from_der(&changed).unwrap();
        let extensions = read.tbs().crl_extensions.as_ref().unwrap();
        assert_pkix_refusal(extensions.issuing_distribution_point(), ValueError::BooleanLength);
    }
}

/// A time-stamp request's `certReq`, a BOOLEAN that is a member of the message itself.
#[test]
fn a_time_stamp_request_with_a_cert_req_that_is_not_ff() {
    let digest = [0xAB; 32];
    let request = TimeStampReq::new(MessageImprint::new(ID_SHA256, &digest)).with_cert_req(true);
    let der = request.encode().unwrap();
    assert_eq!(TimeStampReq::from_der(&der).unwrap(), request);
    let cert_req: (&[u8], usize) = (&[0x01, 0x01, 0xFF], 0);

    #[track_caller]
    fn assert_refusal(result: Result<TimeStampReq<'_>, TSPError>, value: ValueError) {
        match result {
            Err(TSPError::ASN1(error)) if is_value_error(&error, &value) => {}
            other => panic!("expected {value:?}, found {other:?}"),
        }
    }

    for octet in TRUE_IN_BER {
        let changed = with_boolean(&der, cert_req, &[octet]);
        assert_refusal(TimeStampReq::from_der(&changed), ValueError::BooleanNotDER);
        let read = TimeStampReq::from_ber_with(&changed, &Config::BER).unwrap();
        assert!(read.cert_req);
        assert_eq!(read, request);
    }
    for contents in [&[][..], &[0xFF, 0xFF]] {
        let changed = with_boolean(&der, cert_req, contents);
        assert_refusal(TimeStampReq::from_der(&changed), ValueError::BooleanLength);
        assert_refusal(
            TimeStampReq::from_ber_with(&changed, &Config::BER),
            ValueError::BooleanLength,
        );
    }
}

/// One way an encoding is BER and not DER, made in a certificate or a CRL whose issuer is
/// [`name`] and which has a critical extension: the value changed, where it begins, and
/// what `from_der` says of it.
struct Form {
    name: &'static str,
    refusal: ErrorKind,
    make: fn(&[u8]) -> (usize, Vec<u8>),
}

/// The whole value that begins at `at`.
fn value_at(der: &[u8], at: usize) -> &[u8] {
    let (header, len) = lengths(&der[at..]);
    &der[at..at + header + len]
}

/// Where `octets` first are in `der`: in the issuer, of what is in both names.
fn first(der: &[u8], octets: &[u8]) -> usize {
    der.windows(octets.len()).position(|w| w == octets).expect("the octets are in the encoding")
}

/// The first `critical TRUE` of an extension, after its identifier under 2.5.29.
fn first_critical(der: &[u8]) -> usize {
    (0..der.len() - 8)
        .find(|at| {
            der[*at..*at + 4] == [0x06, 0x03, 0x55, 0x1D] && der[*at + 5..*at + 8] == [1, 1, 0xFF]
        })
        .expect("a critical extension")
        + 5
}

const FORMS: [Form; 5] = [
    Form {
        name: "a length in the long form, of the common name in the issuer",
        refusal: ErrorKind::NonMinimalLength,
        make: |der| {
            let at = first(der, &CN) + 7;
            (at, vec![0x0C, 0x81, 0x01, b'b'])
        },
    },
    Form {
        name: "an indefinite length, of an attribute in the issuer",
        refusal: ErrorKind::IndefiniteNotAllowed,
        make: |der| {
            let at = first(der, &CN);
            (at, [&[0x30, 0x80][..], &CN[2..], &[0, 0]].concat())
        },
    },
    Form {
        name: "a string in segments, an extension's value",
        refusal: ErrorKind::ConstructedNotAllowed,
        make: |der| {
            let at = first_critical(der) + 3;
            let value = value_at(der, at);
            assert_eq!(value[0], 0x04);
            let (one, two) = value[2..].split_at(1);
            (at, tlv(0x24, &[tlv(0x04, one), tlv(0x04, two)].concat()))
        },
    },
    Form {
        name: "a SET OF out of order, the issuer's attributes",
        refusal: ErrorKind::SetOfNotSorted,
        make: |der| {
            let at = first(der, &[CN, O].concat()) - 2;
            (at, tlv(0x31, &[O, CN].concat()))
        },
    },
    Form {
        name: "a BOOLEAN that is true as 01, an extension's critical",
        refusal: ErrorKind::InvalidValue(ValueError::BooleanNotDER),
        make: |der| (first_critical(der), vec![0x01, 0x01, 0x01]),
    },
];

/// `encoding` with an octet of the organization's name, in the issuer, another.
fn altered(encoding: &[u8]) -> Vec<u8> {
    let mut altered = encoding.to_vec();
    altered[first(encoding, &O) + 9] ^= 1;
    altered
}

#[track_caller]
fn assert_signed_by(
    verify: impl Fn(&PublicKeyOf) -> Result<(), PKIXError>,
    pk: &PublicKeyOf,
    other: &PublicKeyOf,
) {
    verify(pk).unwrap();
    let wrong = verify(other);
    assert!(matches!(wrong, Err(PKIXError::Signature(_))), "{wrong:?}");
}

/// Each form in a certificate signed over its DER form: `from_der` refuses it, at the value
/// that is not DER, and `from_ber` reads it and verifies it, under its key alone and not
/// with another octet changed.
#[test]
fn a_certificate_not_in_der_is_refused_by_from_der_and_verifies_from_ber() {
    let (pk, sk, other) = keys();
    let der = certificate(&sk, &pk);
    let original = Certificate::from_der(&der).unwrap();
    for form in &FORMS {
        let (at, value) = (form.make)(&der);
        let changed = with_value(&der, 0, at, &value);
        assert_ne!(changed, der, "{}", form.name);

        for refused in
            [Certificate::from_der(&changed), Certificate::from_ber_with(&changed, &Config::DER)]
        {
            let Err(PKIXError::ASN1(error)) = refused else { panic!("{}: {refused:?}", form.name) };
            assert_eq!(error.kind(), &form.refusal, "{}", form.name);
            let offset = usize::try_from(error.offset()).unwrap();
            assert!((at..at + value.len()).contains(&offset), "{}: {offset} {at}", form.name);
        }

        let mut scratch = vec![0u8; definite_len(changed.len())];
        let read = Certificate::from_ber(&changed, &mut scratch).unwrap();
        assert_eq!(read.tbs().serial_number, original.tbs().serial_number, "{}", form.name);
        assert_signed_by(|key| read.verify_signature(&KeyVerifierProvider::new(key)), &pk, &other);
        let mut scratch = Vec::new();
        let read = Certificate::from_ber_vec_backed(&changed, &mut scratch).unwrap();
        assert_signed_by(|key| read.verify_signature(&KeyVerifierProvider::new(key)), &pk, &other);

        let altered = altered(&changed);
        let mut scratch = Vec::new();
        let read = Certificate::from_ber_vec_backed(&altered, &mut scratch).unwrap();
        let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
        assert!(matches!(refused, Err(PKIXError::Signature(_))), "{}: {refused:?}", form.name);
    }
}

/// The same in a certificate that a signed-data message carries: it is read from the
/// message, which is BER, and verifies.
#[test]
fn a_certificate_not_in_der_in_signed_data_verifies() {
    let (pk, sk, other) = keys();
    let der = certificate(&sk, &pk);
    let original = Certificate::from_der(&der).unwrap();
    let message = message(&der, &sk);
    let carried_at = message.windows(der.len()).position(|w| w == der).unwrap();
    for form in &FORMS {
        let (at, value) = (form.make)(&der);
        let changed = with_value(&message, 0, carried_at + at, &value);
        for (changed, verifies) in [(changed.clone(), true), (altered(&changed), false)] {
            let mut scratch = Vec::new();
            let info = ContentInfo::from_ber_vec_backed(&changed, &mut scratch).unwrap();
            let signed = info.signed_data().unwrap();
            let mut certificates = signed.certificates();
            let carried = certificates.next().unwrap().unwrap();
            assert!(certificates.next().is_none());
            assert_eq!(carried.tbs().subject, original.tbs().subject, "{}", form.name);
            if verifies {
                assert_signed_by(
                    |key| carried.verify_signature(&KeyVerifierProvider::new(key)),
                    &pk,
                    &other,
                );
            } else {
                let refused = carried.verify_signature(&KeyVerifierProvider::new(&pk));
                assert!(matches!(refused, Err(PKIXError::Signature(_))), "{}", form.name);
            }
        }
    }
}

/// And in a CRL.
#[test]
fn a_crl_not_in_der_is_refused_by_from_der_and_verifies_from_ber() {
    let (pk, sk, other) = keys();
    let der = crl(&sk);
    CertificateList::from_der(&der)
        .unwrap()
        .verify_signature(&KeyVerifierProvider::new(&pk))
        .unwrap();
    for form in &FORMS {
        let (at, value) = (form.make)(&der);
        let changed = with_value(&der, 0, at, &value);
        let refused = CertificateList::from_der(&changed);
        let Err(PKIXError::ASN1(error)) = refused else { panic!("{}: {refused:?}", form.name) };
        assert_eq!(error.kind(), &form.refusal, "{}", form.name);
        let offset = usize::try_from(error.offset()).unwrap();
        assert!((at..at + value.len()).contains(&offset), "{}: {offset} {at}", form.name);

        let mut scratch = vec![0u8; definite_len(changed.len())];
        let read = CertificateList::from_ber(&changed, &mut scratch).unwrap();
        assert_signed_by(|key| read.verify_signature(&KeyVerifierProvider::new(key)), &pk, &other);
        let mut scratch = Vec::new();
        let read = CertificateList::from_ber_vec_backed(&changed, &mut scratch).unwrap();
        assert_signed_by(|key| read.verify_signature(&KeyVerifierProvider::new(key)), &pk, &other);

        let altered = altered(&changed);
        let mut scratch = Vec::new();
        let read = CertificateList::from_ber_vec_backed(&altered, &mut scratch).unwrap();
        assert!(read.verify_signature(&KeyVerifierProvider::new(&pk)).is_err(), "{}", form.name);
    }
}

/// `encoding` with the common name's length in the long form, at its first place or its
/// last, and where the string then begins.
fn with_long_length(encoding: &[u8], last: bool) -> (usize, Vec<u8>) {
    let at = match last {
        true => encoding.windows(CN.len()).rposition(|w| w == CN).unwrap(),
        false => first(encoding, &CN),
    } + 7;
    (at, with_value(encoding, 0, at, &[0x0C, 0x81, 0x01, b'b']))
}

#[track_caller]
fn assert_long_length(error: &Error, at: usize) {
    assert_eq!((error.kind(), error.offset()), (&ErrorKind::NonMinimalLength, at as u64 + 1));
}

/// The other values that are signed are held to the form by `from_der` as a certificate is,
/// in a name, which is not read as it is decoded: a certification request, a CRMF request
/// and a CMP message. Each is read under BER and verifies. A CRMF request in a list of them
/// and a certificate among a CMP message's extra certificates are refused as they are read
/// from the list.
#[test]
fn a_request_or_a_message_not_in_der_is_refused_by_from_der() {
    let (pk, sk, _) = keys();
    let provider = KeyVerifierProvider::new(&pk);
    let signer = || DeterministicKeySigner::new(&sk).unwrap();
    let point = pk.encode();
    let spki = || ec_subject_public_key_info::<P256>(&point).unwrap();
    let mut scratch = [0u8; 64];
    let name = NameBuilder::new(&mut scratch).with_rdns(&name()).finish().unwrap();

    let request = CertificationRequestBuilder::new(name.clone(), spki()).sign(signer()).unwrap();
    CertificationRequest::from_der(&request).unwrap().verify_signature(&provider).unwrap();
    let (at, long) = with_long_length(&request, false);
    let Err(PKIXError::ASN1(error)) = CertificationRequest::from_der(&long) else { panic!() };
    assert_long_length(&error, at);
    let read = CertificationRequest::from_ber_with(&long, &Config::BER).unwrap();
    read.verify_signature(&provider).unwrap();
    let at = first(&request, &[CN, O].concat()) - 2;
    let unsorted = with_value(&request, 0, at, &tlv(0x31, &[O, CN].concat()));
    let Err(PKIXError::ASN1(error)) = CertificationRequest::from_der(&unsorted) else { panic!() };
    assert_eq!((error.kind(), error.offset()), (&ErrorKind::SetOfNotSorted, at as u64 + 2 + 10));

    let template = CertTemplate::new().with_subject(name.clone()).with_public_key(spki());
    let request = CertReqMsgBuilder::new(Int::new(&[0]).unwrap(), template).sign(signer()).unwrap();
    CertReqMsg::from_der(&request).unwrap().verify_pop_signature(&provider).unwrap();
    let (at, long) = with_long_length(&request, false);
    let Err(CRMFError::ASN1(error)) = CertReqMsg::from_der(&long) else { panic!() };
    assert_long_length(&error, at);
    let read = CertReqMsg::from_ber_with(&long, &Config::BER).unwrap();
    read.verify_pop_signature(&provider).unwrap();
    let list = tlv(0x30, &long);
    let read = CertReqMessages::from_der(&list).unwrap();
    let Some(Err(error)) = read.iter().next() else { panic!() };
    assert_long_length(&error, at + lengths(&list).0);

    let requests = [CertReqMsg::from_der(&request).unwrap()];
    let certificate = certificate(&sk, &pk);
    let certificates = [Certificate::from_der(&certificate).unwrap()];
    let header = PKIHeader::new(
        Pvno::cmp2000,
        GeneralName::DirectoryName(name.clone()),
        GeneralName::DirectoryName(name),
    );
    let message =
        PKIMessageBuilder::new(header, PKIBody::ir(CertReqMessages::from_slice(&requests)))
            .with_extra_certs(&certificates)
            .sign(signer())
            .unwrap();
    PKIMessage::from_der(&message).unwrap().verify_signature(&provider).unwrap();
    let (at, long) = with_long_length(&message, false);
    let Err(CMPError::ASN1(error)) = PKIMessage::from_der(&long) else { panic!() };
    assert_long_length(&error, at);
    let read = PKIMessage::from_ber_with(&long, &Config::BER).unwrap();
    read.verify_signature(&provider).unwrap();
    // In the subject of the extra certificate, the last name of the message.
    let (at, long) = with_long_length(&message, true);
    let read = PKIMessage::from_der(&long).unwrap();
    read.verify_signature(&provider).unwrap();
    let Some(Err(error)) = read.extra_certs.as_ref().unwrap().iter().next() else { panic!() };
    assert_long_length(&error, at);
}

/// What is no part of the DER form is refused where it is read, as before: the contents
/// of an extension's value, here a length in the long form in basicConstraints, and an
/// extension's `critical` written out as FALSE, its DEFAULT. Neither verifies.
#[test]
fn what_the_form_does_not_cover_is_refused_where_it_is_read() {
    let (pk, sk, _) = keys();
    let der = certificate(&sk, &pk);
    let at = boolean_at(&der, BASIC_CONSTRAINTS_CA) - 2;
    let in_value = with_value(&der, 0, at, &[0x30, 0x81, 0x03, 0x01, 0x01, 0xFF]);
    let at = boolean_at(&der, KEY_USAGE_CRITICAL);
    let default = with_value(&der, 0, at, &[0x01, 0x01, 0x00]);
    for (changed, kind) in
        [(in_value, ErrorKind::NonMinimalLength), (default, ErrorKind::DefaultValueEncoded)]
    {
        let read = Certificate::from_der(&changed).unwrap();
        let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
        assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
        let extensions = read.extensions().unwrap();
        let found = extensions.basic_constraints().and(extensions.key_usage().map(drop));
        let Err(PKIXError::ASN1(error)) = found else { panic!("{found:?}") };
        assert_eq!(error.kind(), &kind);
    }
}

/// A configuration under DER that tolerates a SET OF out of order leaves the order to the
/// types, as `from_ber_with` says of an unsorted relative distinguished name: the
/// certificate is read, and verifies over its DER form.
#[test]
fn an_unsorted_name_is_read_under_der_with_its_tolerance() {
    use bouncycastle_pkix::asn1::{Tolerance, Tolerances};
    let (pk, sk, other) = keys();
    let der = certificate(&sk, &pk);
    let (at, value) = (FORMS[3].make)(&der);
    let changed = with_value(&der, 0, at, &value);
    let tolerant = Config::DER.with_tolerances(Tolerances::NONE.with(Tolerance::UnsortedSetOf));
    let read = Certificate::from_ber_with(&changed, &tolerant).unwrap();
    assert_signed_by(|key| read.verify_signature(&KeyVerifierProvider::new(key)), &pk, &other);
    // Its other forms are refused still.
    for form in [&FORMS[0], &FORMS[1], &FORMS[2], &FORMS[4]] {
        let (at, value) = (form.make)(&der);
        let changed = with_value(&der, 0, at, &value);
        assert!(Certificate::from_ber_with(&changed, &tolerant).is_err(), "{}", form.name);
    }
}
