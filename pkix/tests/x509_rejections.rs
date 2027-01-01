//! What the decoder and the builders refuse, on hand-assembled DER around a minimal
//! certificate.

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_core::errors::{
    KDFError, KEMError, KeyAgreementError, KeyTransportError, MACError, RNGError, SignatureError,
    SymmetricCipherError,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    BitString, Config, ErrorKind, Int, Tolerance, Tolerances, UTF8String,
};
use bouncycastle_pkix::cms::CMSError;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AttributeTypeAndValue, AttributeValue, BasicConstraints, Certificate,
    Extension, Extensions, KeyUsage, Name, SubjectPublicKeyInfo, TBSCertificate, Time, Validity,
    Version, oid,
};
use common::{hex, seq, tlv};

/// `id-at-commonName` as a DER OBJECT IDENTIFIER, used for every identifier here.
const OID_CN: &str = "06 03 55 04 03";

/// A name of one RDN with one attribute, `CN=a` as UTF8String.
fn name_der() -> Vec<u8> {
    seq(&[&tlv(0x31, &seq(&[&hex(OID_CN), &tlv(0x0C, b"a")]))])
}

fn algorithm_der() -> Vec<u8> {
    seq(&[&hex(OID_CN)])
}

fn validity_der() -> Vec<u8> {
    seq(&[&tlv(0x17, b"260101000000Z"), &tlv(0x17, b"360101000000Z")])
}

fn spki_der() -> Vec<u8> {
    seq(&[&algorithm_der(), &tlv(0x03, &[0x00, 0xAA])])
}

/// The TBS fields after `version`, through `subjectPublicKeyInfo`.
fn tbs_body() -> Vec<u8> {
    [tlv(0x02, &[1]), algorithm_der(), name_der(), validity_der(), name_der(), spki_der()].concat()
}

fn certificate_der(tbs: &[u8]) -> Vec<u8> {
    seq(&[tbs, &algorithm_der(), &tlv(0x03, &[0x00, 0xBB])])
}

fn kind(result: Result<Certificate<'_>, PKIXError>) -> ErrorKind {
    match result {
        Err(PKIXError::ASN1(e)) => e.kind().clone(),
        other => panic!("expected an ASN.1 error, got {other:?}"),
    }
}

#[test]
fn a_minimal_v1_certificate_decodes() {
    let der = certificate_der(&seq(&[&tbs_body()]));
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.tbs().version, Version::V1);
    assert!(cert.tbs().extensions.is_none());
    assert_eq!(cert.tbs().issuer, cert.tbs().subject);
    let attribute =
        cert.tbs().issuer.iter().next().unwrap().unwrap().iter().next().unwrap().unwrap();
    assert_eq!(attribute.r#type, oid::ID_AT_COMMON_NAME);
    assert_eq!(attribute.value, AttributeValue::UTF8String(UTF8String::new("a")));
}

#[test]
fn trailing_bytes_are_refused() {
    let mut der = certificate_der(&seq(&[&tbs_body()]));
    der.push(0);
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::TrailingData);
}

#[test]
fn an_encoded_default_version_needs_the_tolerance() {
    let tbs = seq(&[&tlv(0xA0, &tlv(0x02, &[0])), &tbs_body()]);
    let der = certificate_der(&tbs);
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::DefaultValueEncoded);
    let tolerant = Config::DER.with_tolerances(Tolerances::NONE.with(Tolerance::EncodedDefault));
    let cert = Certificate::from_ber_with(&der, &tolerant).unwrap();
    assert_eq!(cert.tbs().version, Version::V1);
    // BER decoding accepts it outright.
    assert!(Certificate::from_ber_with(&der, &Config::BER).is_ok());
}

#[test]
fn an_encoded_critical_false_needs_the_tolerance() {
    let bc = seq(&[&hex("06 03 55 1D 13"), &tlv(0x01, &[0x00]), &tlv(0x04, &[0x30, 0x00])]);
    let extensions = tlv(0xA3, &seq(&[&bc]));
    let tbs = seq(&[&tlv(0xA0, &tlv(0x02, &[2])), &tbs_body(), &extensions]);
    let der = certificate_der(&tbs);
    // The extension list is read lazily, so the certificate decodes and the extension's
    // encoded DEFAULT is refused when the extension is read.
    let cert = Certificate::from_der(&der).unwrap();
    let strict = cert.tbs().extensions.as_ref().unwrap().get(&oid::ID_CE_BASIC_CONSTRAINTS);
    assert!(
        matches!(strict, Err(PKIXError::ASN1(ref e)) if *e.kind() == ErrorKind::DefaultValueEncoded)
    );
    let tolerant = Config::DER.with_tolerances(Tolerances::NONE.with(Tolerance::EncodedDefault));
    let cert = Certificate::from_ber_with(&der, &tolerant).unwrap();
    let ext = cert.tbs().extensions.as_ref().unwrap().get(&oid::ID_CE_BASIC_CONSTRAINTS).unwrap();
    assert!(!ext.unwrap().critical);
}

#[test]
fn indefinite_length_is_refused_under_der_and_accepted_under_ber() {
    let tbs = seq(&[&tbs_body()]);
    let mut der = vec![0x30, 0x80];
    der.extend_from_slice(&tbs);
    der.extend_from_slice(&algorithm_der());
    der.extend_from_slice(&tlv(0x03, &[0x00, 0xBB]));
    der.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::IndefiniteNotAllowed);
    assert!(Certificate::from_ber_with(&der, &Config::BER).is_ok());
}

#[test]
fn extensions_need_version_3() {
    let bc = seq(&[&hex("06 03 55 1D 13"), &tlv(0x04, &[0x30, 0x00])]);
    let extensions = tlv(0xA3, &seq(&[&bc]));
    // v1 (default, omitted) with extensions.
    let der = certificate_der(&seq(&[&tbs_body(), &extensions]));
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::ConstraintViolated);
    // v2 with extensions.
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[1])), &tbs_body(), &extensions]));
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::ConstraintViolated);
    // v3 with extensions.
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[2])), &tbs_body(), &extensions]));
    assert_eq!(Certificate::from_der(&der).unwrap().tbs().version, Version::V3);
}

#[test]
fn unique_identifiers_need_version_2_or_3() {
    let issuer_uid = tlv(0x81, &[0x00, 0x01]);
    let der = certificate_der(&seq(&[&tbs_body(), &issuer_uid]));
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::ConstraintViolated);
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[1])), &tbs_body(), &issuer_uid]));
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.tbs().version, Version::V2);
    assert_eq!(cert.tbs().issuer_unique_id.as_ref().unwrap().data(), &[0x01]);
    assert!(cert.tbs().subject_unique_id.is_none());
}

#[test]
fn version_4_is_refused() {
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[3])), &tbs_body()]));
    assert_eq!(
        kind(Certificate::from_der(&der)),
        ErrorKind::InvalidValue(bouncycastle_pkix::asn1::ValueError::IntegerOutOfRange)
    );
}

#[test]
fn an_empty_extension_list_is_refused() {
    let der = certificate_der(&seq(&[
        &tlv(0xA0, &tlv(0x02, &[2])),
        &tbs_body(),
        &tlv(0xA3, &[0x30, 0x00]),
    ]));
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::ConstraintViolated);
}

#[test]
fn a_repeated_extension_is_refused() {
    let bc = seq(&[&hex("06 03 55 1D 13"), &tlv(0x04, &[0x30, 0x00])]);
    let extensions = tlv(0xA3, &seq(&[&bc, &bc]));
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[2])), &tbs_body(), &extensions]));
    assert_eq!(kind(Certificate::from_der(&der)), ErrorKind::ConstraintViolated);
    // The same through the builder.
    let one = Extension::new(oid::ID_CE_BASIC_CONSTRAINTS, false, &[0x30, 0x00]);
    let mut scratch = [0u8; 64];
    assert!(matches!(
        Extensions::from_slice(&[one.clone(), one], &mut scratch),
        Err(PKIXError::ASN1(_))
    ));
    assert!(matches!(Extensions::from_slice(&[], &mut scratch), Err(PKIXError::ASN1(_))));
}

#[test]
fn a_malformed_typed_extension_surfaces_when_read() {
    // basicConstraints whose value is an INTEGER, and keyUsage with a trailing zero bit
    // (BIT STRING `03 02 05 40`: bits 0 1 0).
    let bc = seq(&[&hex("06 03 55 1D 13"), &tlv(0x04, &tlv(0x02, &[1]))]);
    let ku = seq(&[&hex("06 03 55 1D 0F"), &tlv(0x04, &hex("03 02 05 40"))]);
    let extensions = tlv(0xA3, &seq(&[&bc, &ku]));
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[2])), &tbs_body(), &extensions]));
    let cert = Certificate::from_der(&der).unwrap();
    let extensions = cert.tbs().extensions.as_ref().unwrap();
    assert_eq!(extensions.len(), 2);
    assert!(matches!(extensions.basic_constraints(), Err(PKIXError::ASN1(_))));
    assert!(matches!(extensions.key_usage(), Err(PKIXError::ASN1(_))));
    // A trailing-zero-bit keyUsage is BER, and the extension value is always read as DER.
    assert!(matches!(
        Certificate::from_ber_with(&der, &Config::BER)
            .unwrap()
            .tbs()
            .extensions
            .as_ref()
            .unwrap()
            .key_usage(),
        Err(PKIXError::ASN1(_))
    ));
}

#[test]
fn path_len_constraint_needs_ca() {
    let bc_value = seq(&[&tlv(0x02, &[0])]);
    let bc = seq(&[&hex("06 03 55 1D 13"), &tlv(0x04, &bc_value)]);
    let extensions = tlv(0xA3, &seq(&[&bc]));
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[2])), &tbs_body(), &extensions]));
    let cert = Certificate::from_der(&der).unwrap();
    let result = cert.tbs().extensions.as_ref().unwrap().basic_constraints();
    assert!(
        matches!(result, Err(PKIXError::ASN1(ref e)) if *e.kind() == ErrorKind::ConstraintViolated)
    );
}

#[test]
fn an_unrecognized_critical_extension_is_found() {
    // An extension under id-ce 99, critical, with an empty OCTET STRING value.
    let other = seq(&[&hex("06 03 55 1D 63"), &tlv(0x01, &[0xFF]), &tlv(0x04, &[])]);
    let bc = seq(&[&hex("06 03 55 1D 13"), &tlv(0x01, &[0xFF]), &tlv(0x04, &[0x30, 0x00])]);
    let extensions = tlv(0xA3, &seq(&[&bc, &other]));
    let der = certificate_der(&seq(&[&tlv(0xA0, &tlv(0x02, &[2])), &tbs_body(), &extensions]));
    let cert = Certificate::from_der(&der).unwrap();
    let extensions = cert.tbs().extensions.as_ref().unwrap();
    let known = [oid::ID_CE_BASIC_CONSTRAINTS, oid::ID_CE_KEY_USAGE];
    let found = extensions.unrecognized_critical(&known).unwrap().unwrap();
    assert_eq!(found.extn_id.to_string(), "2.5.29.99");
    assert!(found.extn_value.as_bytes().is_empty());
    let known = [oid::ID_CE_BASIC_CONSTRAINTS, found.extn_id.clone()];
    assert!(extensions.unrecognized_critical(&known).unwrap().is_none());
    assert!(extensions.get(&oid::ID_CE_KEY_USAGE).unwrap().is_none());
}

#[test]
fn the_builders_refuse_what_the_decoder_refuses() {
    let cn = [AttributeTypeAndValue {
        r#type: oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("a")),
    }];
    let mut name_scratch = [0u8; 32];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let tbs = |version, uid: Option<BitString<'static>>, extensions| TBSCertificate {
        version,
        serial_number: Int::new(&[1]).unwrap(),
        signature: AlgorithmIdentifier::new(oid::ID_AT_COMMON_NAME),
        issuer: name.clone(),
        validity: Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        },
        subject: name.clone(),
        subject_public_key_info: SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier::new(oid::ID_AT_COMMON_NAME),
            subject_public_key: BitString::new(0, &[0xAA]).unwrap(),
        },
        issuer_unique_id: uid,
        subject_unique_id: None,
        extensions,
    };
    let mut bc_scratch = [0u8; 16];
    let bc = BasicConstraints::ca().to_extension(true, &mut bc_scratch).unwrap();
    let mut ext_scratch = [0u8; 32];
    let extensions = Extensions::from_slice(&[bc], &mut ext_scratch).unwrap();
    let mut out = [0u8; 256];
    let uid = BitString::new(0, &[1]).unwrap();
    assert!(tbs(Version::V1, None, Some(extensions.clone())).encode_out(&mut out).is_err());
    assert!(tbs(Version::V2, None, Some(extensions.clone())).encode_out(&mut out).is_err());
    assert!(tbs(Version::V1, Some(uid.clone()), None).encode_out(&mut out).is_err());
    assert!(tbs(Version::V2, Some(uid.clone()), None).encode_out(&mut out).is_ok());
    assert!(tbs(Version::V3, Some(uid), Some(extensions)).encode_out(&mut out).is_ok());
    assert!(tbs(Version::V1, None, None).encode_out(&mut out).is_ok());
    // A nonconforming serial number is representable.
    let mut zero = tbs(Version::V1, None, None);
    zero.serial_number = Int::new(&[0]).unwrap();
    assert!(!zero.serial_number_is_conforming());
    zero.serial_number = Int::new(&[0xFF]).unwrap();
    assert!(!zero.serial_number_is_conforming());
    let long = [1u8; 21];
    zero.serial_number = Int::new(&long).unwrap();
    assert!(!zero.serial_number_is_conforming());
    let max = [1u8; 20];
    zero.serial_number = Int::new(&max).unwrap();
    assert!(zero.serial_number_is_conforming());
    assert!(zero.encode_out(&mut out).is_ok());
    let _ = KeyUsage::ALL;
}

/// The error a [`PKIXError`] wraps is in its text and is its source.
#[test]
fn an_error_says_what_it_wraps() {
    use std::error::Error;
    fn check<E: Error + PartialEq + 'static>(wrap: fn(E) -> PKIXError, inner: fn() -> E, of: &str) {
        let error = wrap(inner());
        assert_eq!(error.to_string(), format!("{of}: {}", inner()));
        assert_eq!(error.source().and_then(|e| e.downcast_ref()), Some(&inner()), "{of}");
    }
    let asn1 = || bouncycastle_pkix::asn1::Error::new(ErrorKind::CapacityExceeded, 7);
    check(PKIXError::ASN1, asn1, "ASN.1");
    check(PKIXError::Signature, || SignatureError::RejectionLimitExceeded, "signature");
    check(PKIXError::KEM, || KEMError::DecapsulationFailed, "KEM");
    check(PKIXError::KDF, || KDFError::InvalidLength("too long"), "key derivation");
    check(PKIXError::KeyAgreement, || KeyAgreementError::AgreementFailed, "key agreement");
    check(PKIXError::KeyTransport, || KeyTransportError::DecryptionFailed, "key transport");
    check(PKIXError::Cipher, || SymmetricCipherError::AEADTagCheckFailed, "cipher");
    check(PKIXError::MAC, || MACError::InvalidLength("too short"), "MAC");
    check(PKIXError::RNG, || RNGError::ReseedRequired, "RNG");
    assert!(PKIXError::AlgorithmMismatch.source().is_none());
}

/// The same of `CMSError`, and the name of an attribute in the two that have one.
#[test]
fn a_cms_error_says_what_it_wraps() {
    use std::error::Error;
    fn check<E: Error + PartialEq + 'static>(wrap: fn(E) -> CMSError, inner: fn() -> E, of: &str) {
        let error = wrap(inner());
        assert_eq!(error.to_string(), format!("{of}{}", inner()));
        assert_eq!(error.source().and_then(|e| e.downcast_ref()), Some(&inner()), "{of}");
    }
    let asn1 = || bouncycastle_pkix::asn1::Error::new(ErrorKind::CapacityExceeded, 7);
    check(CMSError::ASN1, asn1, "ASN.1: ");
    check(CMSError::Signature, || SignatureError::RejectionLimitExceeded, "signature: ");
    check(CMSError::PKIX, || PKIXError::AlgorithmMismatch, "");

    let named = |error: CMSError| (error.to_string(), error.source().is_none());
    assert_eq!(named(CMSError::MissingAttribute("x")), ("no x attribute".into(), true));
    assert_eq!(named(CMSError::RepeatedAttribute("x")), ("more than one x attribute".into(), true));
    assert_eq!(named(CMSError::NotSignedData), ("not signed-data".into(), true));
}
