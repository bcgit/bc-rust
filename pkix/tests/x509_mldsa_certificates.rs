//! The ML-DSA certificates of RFC 9881's examples (bc-test-data/pkix/cert/mldsa, one PEM per
//! parameter set): each decodes, verifies its self-signature with the key from its own
//! subjectPublicKeyInfo, rebuilds from its parts to the same bytes, and fails to verify once
//! a byte of the signature or of the signed part is changed.
#![cfg(feature = "mldsa")]

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_core::signature_key::VerifyingKey;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::PublicKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate, KeyUsage, oid};
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA65,
    MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65PublicKey, MLDSA87, MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
    MLDSA87PublicKey,
};
use bouncycastle_rng::DefaultRNG;

fn check<A, PK, const SIG_LEN: usize, const PK_LEN: usize>(file: &str, expected: OID<'static>)
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    PK: VerifyingKey<A, SIG_LEN> + PublicKey<PK_LEN>,
{
    let Some(pem) = common::mldsa_pem(file) else { return };
    let der = common::pem_block(&pem, "CERTIFICATE");
    let cert = Certificate::from_der(&der).unwrap();
    assert_eq!(cert.signature_algorithm, AlgorithmIdentifier::new(expected.clone()));
    assert_eq!(cert.tbs().signature, cert.signature_algorithm);
    let spki = &cert.tbs().subject_public_key_info;
    assert_eq!(spki.algorithm, AlgorithmIdentifier::new(expected));
    assert_eq!(spki.subject_public_key.unused_bits(), 0);
    assert_eq!(spki.subject_public_key.data().len(), PK_LEN);
    assert_eq!(cert.signature_value.data().len(), SIG_LEN);

    let pk = PK::from_bytes(spki.subject_public_key.data()).unwrap();
    cert.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();

    // RFC 9881 Section 4: a CA key with digitalSignature, keyCertSign and cRLSign.
    let extensions = cert.tbs().extensions.as_ref().unwrap();
    let ku = extensions.key_usage().unwrap().unwrap();
    assert!(ku.has(KeyUsage::digitalSignature) && ku.has(KeyUsage::keyCertSign));
    assert!(ku.has(KeyUsage::cRLSign) && !ku.has(KeyUsage::keyEncipherment));
    assert!(extensions.get(&oid::ID_CE_KEY_USAGE).unwrap().unwrap().critical);
    let bc = extensions.basic_constraints().unwrap().unwrap();
    assert!(bc.is_ca() && bc.path_len_constraint().is_none());
    assert!(extensions.get(&oid::ID_CE_BASIC_CONSTRAINTS).unwrap().unwrap().critical);

    // Rebuilt from its parts, the certificate encodes to the input.
    let rebuilt = Certificate::new(
        cert.tbs().clone(),
        cert.signature_algorithm.clone(),
        cert.signature_value.clone(),
    );
    let mut out = vec![0u8; der.len()];
    assert_eq!(rebuilt.encode_out(&mut out).unwrap(), der.len());
    assert_eq!(out, der);

    // One bit of the signature, then one of the serial number.
    let mut bad_signature = der.clone();
    *bad_signature.last_mut().unwrap() ^= 0x01;
    let cert = Certificate::from_der(&bad_signature).unwrap();
    assert!(matches!(
        cert.verify_signature(&KeyVerifierProvider::new(&pk)),
        Err(PKIXError::Signature(_))
    ));
    let mut bad_tbs = der.clone();
    let serial_at = der.windows(2).position(|w| w == [0x02, 0x14]).expect("the serial");
    bad_tbs[serial_at + 3] ^= 0x01;
    let cert = Certificate::from_der(&bad_tbs).unwrap();
    assert!(matches!(
        cert.verify_signature(&KeyVerifierProvider::new(&pk)),
        Err(PKIXError::Signature(_))
    ));
}

#[test]
fn ml_dsa_44() {
    check::<MLDSA44, MLDSA44PublicKey, MLDSA44_SIG_LEN, MLDSA44_PK_LEN>(
        "ML-DSA-44.pem",
        oid::ID_ML_DSA_44,
    );
}

#[test]
fn ml_dsa_65() {
    check::<MLDSA65, MLDSA65PublicKey, MLDSA65_SIG_LEN, MLDSA65_PK_LEN>(
        "ML-DSA-65.pem",
        oid::ID_ML_DSA_65,
    );
}

#[test]
fn ml_dsa_87() {
    check::<MLDSA87, MLDSA87PublicKey, MLDSA87_SIG_LEN, MLDSA87_PK_LEN>(
        "ML-DSA-87.pem",
        oid::ID_ML_DSA_87,
    );
}

/// A key of another algorithm is refused before any cryptography runs.
#[test]
fn the_algorithm_must_match_the_key() {
    let Some(pem) = common::mldsa_pem("ML-DSA-65.pem") else { return };
    let der = common::pem_block(&pem, "CERTIFICATE");
    let cert = Certificate::from_der(&der).unwrap();
    let (pk44, _) = MLDSA44PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    assert!(matches!(
        cert.verify_signature(&KeyVerifierProvider::new(&pk44)),
        Err(PKIXError::AlgorithmMismatch)
    ));
}

/// The raw signature value must be exactly the parameter set's length.
#[test]
fn the_signature_value_is_the_raw_signature() {
    let signature = [0x5Au8; MLDSA65_SIG_LEN];
    let mut value = vec![0u8; MLDSA65_SIG_LEN];
    assert_eq!(MLDSA65::signature_value_out(&signature, &mut value).unwrap(), MLDSA65_SIG_LEN);
    assert_eq!(value, signature);
    let mut back = [0u8; MLDSA65_SIG_LEN];
    assert_eq!(MLDSA65::signature_from_value(&value, &mut back).unwrap(), MLDSA65_SIG_LEN);
    assert_eq!(back, signature);
    let mut short = vec![0u8; MLDSA65_SIG_LEN - 1];
    assert!(matches!(
        MLDSA65::signature_value_out(&signature, &mut short),
        Err(PKIXError::ASN1(_))
    ));
    assert!(matches!(
        MLDSA65::signature_from_value(&value[..MLDSA65_SIG_LEN - 1], &mut back),
        Err(PKIXError::Signature(_))
    ));
    assert_eq!(MLDSA65::MAX_SIGNATURE_VALUE_LEN, MLDSA65_SIG_LEN);
}
