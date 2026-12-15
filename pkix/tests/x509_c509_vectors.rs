//! The X.509 certificates of the C509 draft's examples (bc-test-data/c509/*_x509.hex): three
//! ECDSA P-256 certificates issued by CAs whose keys are not in the set, an RSA one, and a
//! self-signed ECDSA brainpoolP384r1 one, which verifies. Every one decodes and re-encodes to
//! its input.
#![cfg(feature = "ecdsa")]

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_core::traits::PublicKey;
use bouncycastle_digest::sha2::SHA384;
use bouncycastle_ec::Bp384r1;
use bouncycastle_ec::ecdsa::ECDSAPublicKey;
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, Version, oid,
};

fn round_trip(name: &str) -> Option<Vec<u8>> {
    let der = common::c509_der(name)?;
    let cert = Certificate::from_der(&der).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert_eq!(cert.tbs().version, Version::V3);
    let mut out = vec![0u8; der.len()];
    assert_eq!(cert.encode_out(&mut out).unwrap(), der.len(), "{name}");
    assert_eq!(out, der, "{name}");
    Some(der)
}

#[test]
fn p256_certificates_decode() {
    for name in ["a1", "a2", "a3"] {
        let Some(der) = round_trip(name) else { return };
        let cert = Certificate::from_der(&der).unwrap();
        assert_eq!(cert.signature_algorithm, AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA256));
        let spki = &cert.tbs().subject_public_key_info;
        assert_eq!(spki.algorithm.algorithm, oid::ID_EC_PUBLIC_KEY);
        assert_eq!(spki.algorithm.parameters, Some(AlgorithmParameters::OID(oid::SECP256R1)));
        // RFC 5480 Section 2.2: an uncompressed point is 0x04 and two coordinates.
        assert_eq!(spki.subject_public_key.data().len(), 65);
        assert_eq!(spki.subject_public_key.data()[0], 0x04);
        // The signature is a DER SEQUENCE.
        assert_eq!(cert.signature_value.data()[0], 0x30);
    }
}

#[test]
fn a2_subject_carries_a_serial_number_attribute() {
    let Some(der) = round_trip("a2") else { return };
    let cert = Certificate::from_der(&der).unwrap();
    let types: Vec<_> = cert
        .tbs()
        .subject
        .iter()
        .map(|rdn| rdn.unwrap().iter().next().unwrap().unwrap().r#type)
        .collect();
    assert_eq!(
        types,
        [
            oid::ID_AT_COUNTRY_NAME,
            oid::ID_AT_STATE_OR_PROVINCE_NAME,
            oid::ID_AT_LOCALITY_NAME,
            oid::ID_AT_ORGANIZATION_NAME,
            oid::ID_AT_ORGANIZATIONAL_UNIT_NAME,
            oid::ID_AT_SERIAL_NUMBER,
        ]
    );
    let last = cert.tbs().subject.iter().last().unwrap().unwrap();
    assert_eq!(last.iter().next().unwrap().unwrap().value.as_str(), Some("Wt1234"));
}

#[test]
fn a4_rsa_certificate_decodes() {
    let Some(der) = round_trip("a4") else { return };
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(
        cert.signature_algorithm.parameters,
        Some(AlgorithmParameters::Null(Default::default()))
    );
}

#[test]
fn a5_self_signed_brainpool_p384r1_verifies() {
    let Some(der) = round_trip("a5") else { return };
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.signature_algorithm, AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA384));
    let spki = &cert.tbs().subject_public_key_info;
    assert_eq!(spki.algorithm.parameters, Some(AlgorithmParameters::OID(oid::BRAINPOOL_P384R1)));
    assert_eq!(cert.tbs().issuer, cert.tbs().subject);
    let types: Vec<_> = cert
        .tbs()
        .subject
        .iter()
        .map(|rdn| rdn.unwrap().iter().next().unwrap().unwrap().r#type)
        .collect();
    assert_eq!(
        types,
        [
            oid::ID_AT_COMMON_NAME,
            oid::ID_AT_SURNAME,
            oid::ID_AT_TITLE,
            oid::ID_AT_GIVEN_NAME,
            oid::ID_AT_NAME,
        ]
    );
    let pk = ECDSAPublicKey::<Bp384r1, SHA384>::from_bytes(spki.subject_public_key.data()).unwrap();
    cert.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
}
