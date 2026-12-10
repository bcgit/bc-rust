//! The CRL entry extensions of RFC 5280 Section 5.3: a CRL OpenSSL 3.0 wrote with a reason
//! code and an invalidity date on its entry is read, the same values built here encode to
//! the same octets, and what the profile forbids is refused.

use bouncycastle_pkix::PkixError;
use bouncycastle_pkix::asn1::{Decode, ErrorKind, GeneralizedTime, Ia5String};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::oid as x509_oid;
use bouncycastle_pkix::x509::{
    CRLReason, CertificateList, Extension, Extensions, GeneralName, GeneralNames, InvalidityDate,
    NameBuilder,
};

/// `openssl ca -revoke .. -crl_compromise 20261201083000Z`, then `-gencrl`.
const CRL: &str = "\
-----BEGIN X509 CRL-----
MIIBKDCBzgIBATAKBggqhkjOPQQDAjAcMRowGAYDVQQDDBFFeHRlbnNpb24gdGVz
dCBDQRcNMjYxMjEwMTgyMTAyWhcNMjcwMTA5MTgyMTAyWjA9MDsCAhABFw0yNjEy
MTAxODIxMDJaMCYwCgYDVR0VBAMKAQEwGAYDVR0YBBEYDzIwMjYxMjAxMDgzMDAw
WqBCMEAwHwYDVR0jBBgwFoAUqRoVX/3ZDVv+dlREZWlzwA5dcsUwHQYDVR0UBBYC
FAECAwQFBgcICQoLDA0ODxAREhMVMAoGCCqGSM49BAMCA0kAMEYCIQCzNWP5/GLM
72CJapPiYh4SK2HgAyy2Bpj1Z0OhBwubGQIhALdbLgzEeUuuiipTMu8K5RbOlKH2
WkP/RhCaQJaoX9nh
-----END X509 CRL-----
";

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

fn value<'a, T: Decode<'a>>(der: &'a [u8]) -> Result<T, PkixError> {
    Extension::new(x509_oid::ID_CE, false, der).value::<T>()
}

fn kind<T>(result: Result<T, PkixError>) -> ErrorKind {
    match result {
        Err(PkixError::Asn1(e)) => e.kind().clone(),
        _ => panic!("an ASN.1 error"),
    }
}

#[test]
fn an_openssl_crl_entrys_extensions_are_read_and_rebuilt() {
    let crl = der(CRL, label::X509_CRL);
    let crl = CertificateList::from_der(&crl).unwrap();
    let entries: Vec<_> = crl.tbs().revoked_certificates().map(|entry| entry.unwrap()).collect();
    assert_eq!(entries.len(), 1);
    let extensions = entries[0].crl_entry_extensions.as_ref().unwrap();

    assert_eq!(extensions.reason_code().unwrap(), Some(CRLReason::KeyCompromise));
    let date = InvalidityDate(GeneralizedTime::new(2026, 12, 1, 8, 30, 0, 0).unwrap());
    assert_eq!(extensions.invalidity_date().unwrap(), Some(date.clone()));
    assert!(extensions.certificate_issuer().unwrap().is_none());

    // Built here: the extensions OpenSSL wrote, neither critical.
    let (mut reason, mut invalid, mut list) = ([0u8; 8], [0u8; 32], [0u8; 64]);
    let built = [
        CRLReason::KeyCompromise.to_extension(false, &mut reason).unwrap(),
        date.to_extension(false, &mut invalid).unwrap(),
    ];
    assert_eq!(Extensions::from_slice(&built, &mut list).unwrap(), *extensions);

    // The CRL's own extensions have none of them.
    let crl_extensions = crl.tbs().crl_extensions.as_ref().unwrap();
    assert!(crl_extensions.reason_code().unwrap().is_none());
    assert!(crl_extensions.invalidity_date().unwrap().is_none());
}

#[test]
fn every_reason_has_its_value() {
    let reasons = [
        (CRLReason::Unspecified, 0u8),
        (CRLReason::KeyCompromise, 1),
        (CRLReason::CaCompromise, 2),
        (CRLReason::AffiliationChanged, 3),
        (CRLReason::Superseded, 4),
        (CRLReason::CessationOfOperation, 5),
        (CRLReason::CertificateHold, 6),
        (CRLReason::RemoveFromCrl, 8),
        (CRLReason::PrivilegeWithdrawn, 9),
        (CRLReason::AaCompromise, 10),
    ];
    for (reason, number) in reasons {
        let mut scratch = [0u8; 8];
        let extension = reason.to_extension(false, &mut scratch).unwrap();
        assert_eq!(extension.extn_id, x509_oid::ID_CE_CRL_REASONS);
        assert_eq!(extension.extn_value.as_bytes(), [0x0A, 0x01, number]);
        assert_eq!(extension.value::<CRLReason>().unwrap(), reason);
    }
    // "value 7 is not used", and there is none past 10 or below 0.
    for unused in [7u8, 11, 0x7F, 0xFF] {
        let result = value::<CRLReason>(&[0x0A, 0x01, unused]);
        assert!(matches!(kind(result), ErrorKind::InvalidValue(_)), "{unused}");
    }
    // An INTEGER is not an ENUMERATED.
    assert!(value::<CRLReason>(&[0x02, 0x01, 0x01]).is_err());
    let mut small = [0u8; 2];
    assert!(CRLReason::Superseded.to_extension(false, &mut small).is_err());
}

#[test]
fn an_invalidity_date_is_in_whole_seconds() {
    // 20261201083000.5Z
    let fraction = *b"\x18\x1120261201083000.5Z";
    assert_eq!(kind(value::<InvalidityDate>(&fraction)), ErrorKind::ConstraintViolated);
    let date = InvalidityDate(GeneralizedTime::new(2026, 12, 1, 8, 30, 0, 500_000_000).unwrap());
    let mut scratch = [0u8; 32];
    assert!(date.to_extension(false, &mut scratch).is_err());

    let whole = *b"\x18\x0f20261201083000Z";
    let date = value::<InvalidityDate>(&whole).unwrap();
    let extension = date.to_extension(false, &mut scratch).unwrap();
    assert_eq!(extension.extn_id, x509_oid::ID_CE_INVALIDITY_DATE);
    assert_eq!(extension.extn_value.as_bytes(), whole);
}

/// The certificate issuer of an indirect CRL's entry: the issuer's name, critical.
#[test]
fn a_certificate_issuer_round_trips() {
    let mut name = [0u8; 64];
    let issuer = NameBuilder::new(&mut name).with_common_name("Another CA").finish().unwrap();
    let names = [
        GeneralName::DirectoryName(issuer),
        GeneralName::Rfc822Name(Ia5String::new("ca@example.org").unwrap()),
    ];
    let mut scratch = [0u8; 64];
    let id = x509_oid::ID_CE_CERTIFICATE_ISSUER;
    let extension =
        Extension::from_value(id, true, &GeneralNames::from_slice(&names), &mut scratch).unwrap();
    let mut list = [0u8; 96];
    let extensions = Extensions::from_slice(&[extension], &mut list).unwrap();

    let read = extensions.certificate_issuer().unwrap().unwrap();
    let read: Vec<_> = read.iter().map(|name| name.unwrap()).collect();
    assert_eq!(read, names);
    assert!(extensions.get(&x509_oid::ID_CE_CERTIFICATE_ISSUER).unwrap().unwrap().critical);
    assert!(extensions.reason_code().unwrap().is_none());

    // No names is not an issuer.
    let empty = [Extension::new(x509_oid::ID_CE_CERTIFICATE_ISSUER, true, &[0x30, 0x00])];
    let mut list = [0u8; 32];
    let extensions = Extensions::from_slice(&empty, &mut list).unwrap();
    assert_eq!(kind(extensions.certificate_issuer()), ErrorKind::ConstraintViolated);
}
