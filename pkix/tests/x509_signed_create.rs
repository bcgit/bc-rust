//! Certificates signed with the workspace's keys: an ML-DSA-65 self-signed CA, an ECDSA P-256
//! end entity it issues, an ECDSA P-256 self-signed certificate that OpenSSL (when installed)
//! also reads and verifies, and the refusals of signing and verifying.
#![cfg(all(feature = "ecdsa", feature = "mldsa"))]

#[path = "x509_common/mod.rs"]
mod common;

use std::process::Command;

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::PublicKey;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSA;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::ecdsa::ECDSAPublicKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Int, UTF8String};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::operator::{DeterministicKeySigner, KeySigner};
use bouncycastle_pkix::x509::algorithms::{
    ec_subject_public_key_info, ml_dsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, BasicConstraints, Certificate, CertificateBuilder,
    Extensions, KeyUsage, Name, SubjectPublicKeyInfo, TBSCertificate, Time, Validity, Version, oid,
    sign_tbs_certificate_out,
};
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey, MLDSA65PublicKey};
use bouncycastle_rng::DefaultRNG;

fn attribute<'a>(id: bouncycastle_pkix::asn1::OID<'a>, text: &'a str) -> AttributeTypeAndValue<'a> {
    AttributeTypeAndValue { r#type: id, value: AttributeValue::UTF8String(UTF8String::new(text)) }
}

/// A CA's extensions: basicConstraints cA with the path length, keyUsage keyCertSign and
/// cRLSign, both critical (RFC 5280 Sections 4.2.1.3 and 4.2.1.9).
fn ca_extensions<'s>(
    path_len: Option<u32>,
    scratch: &'s mut [u8; 128],
) -> Result<Extensions<'s>, PKIXError> {
    let (bc_scratch, rest) = scratch.split_at_mut(16);
    let (ku_bits, rest) = rest.split_at_mut(2);
    let (ku_scratch, ext_scratch) = rest.split_at_mut(16);
    let extensions = [
        path_len
            .map_or(BasicConstraints::ca(), BasicConstraints::ca_with_path_len)
            .to_extension(true, bc_scratch)?,
        KeyUsage::from_bits(
            KeyUsage::keyCertSign | KeyUsage::cRLSign,
            ku_bits.try_into().expect("two bytes"),
        )?
        .to_extension(true, ku_scratch)?,
    ];
    Extensions::from_slice(&extensions, ext_scratch)
}

fn tbs<'a>(
    serial: &'a [u8],
    signature: bouncycastle_pkix::x509::AlgorithmIdentifier<'a>,
    issuer: Name<'a>,
    subject: Name<'a>,
    spki: SubjectPublicKeyInfo<'a>,
    extensions: Extensions<'a>,
) -> TBSCertificate<'a> {
    TBSCertificate {
        version: Version::V3,
        serial_number: Int::new(serial).unwrap(),
        signature,
        issuer,
        validity: Validity {
            not_before: Time::new(2026, 11, 15, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 11, 15, 0, 0, 0).unwrap(),
        },
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    }
}

#[test]
fn an_ml_dsa_65_ca_signs_itself_and_an_ecdsa_end_entity() {
    let mut rng = DefaultRNG::default();
    let (ca_pk, ca_sk) = MLDSA65PrivateKey::generate(&mut rng).unwrap();
    let ca_pk_bytes = ca_pk.encode();
    let ca_name_attrs = [
        [attribute(oid::ID_AT_ORGANIZATION_NAME, "Example Pty Ltd")],
        [attribute(oid::ID_AT_COMMON_NAME, "Example ML-DSA-65 Root CA")],
    ];
    let mut ca_name_scratch = [0u8; 128];
    let ca_name =
        Name::from_rdns(&[&ca_name_attrs[0], &ca_name_attrs[1]], &mut ca_name_scratch).unwrap();
    let mut ca_ext_scratch = [0u8; 128];
    let ca_tbs = tbs(
        &[0x01],
        MLDSA65::algorithm_identifier(),
        ca_name.clone(),
        ca_name.clone(),
        ml_dsa_subject_public_key_info::<MLDSA65, MLDSA65_SIG_LEN>(&ca_pk_bytes).unwrap(),
        ca_extensions(Some(0), &mut ca_ext_scratch).unwrap(),
    );
    let mut ca_der = vec![0u8; 16384];
    let ca_len =
        sign_tbs_certificate_out(&ca_tbs, KeySigner::new(&ca_sk, &mut rng).unwrap(), &mut ca_der)
            .unwrap();
    let ca_der = &ca_der[..ca_len];

    let ca = Certificate::from_der(ca_der).unwrap();
    assert_eq!(*ca.tbs(), ca_tbs);
    assert_eq!(ca.signature_algorithm, MLDSA65::algorithm_identifier());
    assert_eq!(ca.signature_value.data().len(), MLDSA65_SIG_LEN);
    ca.verify_signature(&KeyVerifierProvider::new(&ca_pk)).unwrap();
    // The key read back from the certificate is the key.
    let spki = &ca.tbs().subject_public_key_info;
    assert_eq!(spki.algorithm, MLDSA65::algorithm_identifier());
    assert_eq!(MLDSA65PublicKey::from_bytes(spki.subject_public_key.data()).unwrap(), ca_pk);
    // A certificate built here carries no signed bytes until it is encoded and decoded.
    let built = Certificate::new(
        ca_tbs.clone(),
        ca.signature_algorithm.clone(),
        ca.signature_value.clone(),
    );
    assert!(matches!(
        built.verify_signature(&KeyVerifierProvider::new(&ca_pk)),
        Err(PKIXError::NoSignedBytes)
    ));
    let mut again = vec![0u8; ca_len];
    assert_eq!(built.encode_out(&mut again).unwrap(), ca_len);
    assert_eq!(again, ca_der);

    // The CA issues an ECDSA P-256 end-entity certificate.
    let (ee_pk, _ee_sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let ee_point = ee_pk.encode();
    let ee_attrs = [attribute(oid::ID_AT_COMMON_NAME, "example.com")];
    let mut ee_name_scratch = [0u8; 64];
    let ee_name = Name::from_rdns(&[&ee_attrs], &mut ee_name_scratch).unwrap();
    let mut bc_scratch = [0u8; 16];
    let mut ku_bits = [0u8; 2];
    let mut ku_scratch = [0u8; 16];
    let ee_extensions = [
        BasicConstraints::end_entity().to_extension(false, &mut bc_scratch).unwrap(),
        KeyUsage::from_bits(KeyUsage::digitalSignature, &mut ku_bits)
            .unwrap()
            .to_extension(true, &mut ku_scratch)
            .unwrap(),
    ];
    let mut ee_ext_scratch = [0u8; 64];
    let ee_tbs = tbs(
        &[0x02],
        MLDSA65::algorithm_identifier(),
        ca_name,
        ee_name,
        ec_subject_public_key_info::<P256>(&ee_point).unwrap(),
        Extensions::from_slice(&ee_extensions, &mut ee_ext_scratch).unwrap(),
    );
    let mut ee_der = vec![0u8; 16384];
    let ee_len =
        sign_tbs_certificate_out(&ee_tbs, KeySigner::new(&ca_sk, &mut rng).unwrap(), &mut ee_der)
            .unwrap();
    let ee = Certificate::from_der(&ee_der[..ee_len]).unwrap();
    ee.verify_signature(&KeyVerifierProvider::new(&ca_pk)).unwrap();
    assert_eq!(ee.tbs().issuer, ca.tbs().subject);
    let spki = &ee.tbs().subject_public_key_info;
    assert_eq!(spki.algorithm.algorithm, oid::ID_EC_PUBLIC_KEY);
    assert_eq!(
        spki.algorithm.parameters,
        Some(bouncycastle_pkix::x509::AlgorithmParameters::OID(oid::SECP256R1))
    );
    let read_back =
        ECDSAPublicKey::<P256, SHA256>::from_bytes(spki.subject_public_key.data()).unwrap();
    assert_eq!(read_back, ee_pk);
    let extensions = ee.tbs().extensions.as_ref().unwrap();
    assert!(!extensions.basic_constraints().unwrap().unwrap().is_ca());
    assert!(extensions.key_usage().unwrap().unwrap().has(KeyUsage::digitalSignature));
}

/// The builder's certificate is the one `sign_tbs_certificate_out` makes from the same fields with
/// the signer's identifier as `signature`: `v3` with extensions, `v1` without.
#[test]
fn the_builder_takes_the_signature_algorithm_from_the_signer() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let (ml_pk, ml_sk) = MLDSA65PrivateKey::generate(&mut rng).unwrap();
    let point = pk.encode();
    let attrs = [attribute(oid::ID_AT_COMMON_NAME, "Example CA")];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&attrs], &mut name_scratch).unwrap();
    let mut ext_scratch = [0u8; 128];
    let extensions = ca_extensions(Some(1), &mut ext_scratch).unwrap();
    let validity = Validity {
        not_before: Time::new(2026, 11, 15, 0, 0, 0).unwrap(),
        not_after: Time::new(2036, 11, 15, 0, 0, 0).unwrap(),
    };
    let builder = CertificateBuilder::new(
        Int::new(&[0x7F]).unwrap(),
        name.clone(),
        validity.clone(),
        name.clone(),
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    );

    // Without extensions, under a deterministic signer so that the bytes can be compared.
    let mut built = vec![0u8; 1024];
    let len =
        builder.clone().sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut built).unwrap();
    built.truncate(len);
    let v1 = TBSCertificate::new(
        Int::new(&[0x7F]).unwrap(),
        ECDSA::<P256, SHA256>::algorithm_identifier(),
        name.clone(),
        validity,
        name,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    );
    assert_eq!(v1.version, Version::V1);
    let mut direct = vec![0u8; 1024];
    let len = sign_tbs_certificate_out(&v1, DeterministicKeySigner::new(&sk).unwrap(), &mut direct)
        .unwrap();
    assert_eq!(built, &direct[..len]);
    let cert = Certificate::from_der(&built).unwrap();
    assert_eq!(*cert.tbs(), v1);
    cert.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();

    // With extensions, and another signer: the same builder, another algorithm.
    let builder = builder.with_extensions(extensions.clone());
    let v3 = v1.with_extensions(extensions);
    let mut built = vec![0u8; 1024];
    let len =
        builder.clone().sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut built).unwrap();
    let len_direct =
        sign_tbs_certificate_out(&v3, DeterministicKeySigner::new(&sk).unwrap(), &mut direct)
            .unwrap();
    assert_eq!(&built[..len], &direct[..len_direct]);
    assert_eq!(Certificate::from_der(&built[..len]).unwrap().tbs().version, Version::V3);

    let mut built = vec![0u8; 8192];
    let len = builder.sign_out(KeySigner::new(&ml_sk, &mut rng).unwrap(), &mut built).unwrap();
    let cert = Certificate::from_der(&built[..len]).unwrap();
    assert_eq!(cert.tbs().signature, MLDSA65::algorithm_identifier());
    assert_eq!(cert.signature_algorithm, MLDSA65::algorithm_identifier());
    cert.verify_signature(&KeyVerifierProvider::new(&ml_pk)).unwrap();
    assert_eq!(TBSCertificate { signature: v3.signature.clone(), ..cert.tbs().clone() }, v3);

    // The refusals are sign_tbs_certificate_out's, with the buffer left zeroed.
    let mut empty_scratch = [0u8; 2];
    let empty = Name::from_rdns(&[], &mut empty_scratch).unwrap();
    let refused = CertificateBuilder::new(
        Int::new(&[0x7F]).unwrap(),
        empty.clone(),
        v3.validity.clone(),
        empty,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    );
    let mut out = vec![0xAAu8; 1024];
    assert!(matches!(
        refused.sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut out),
        Err(PKIXError::InvalidForCreation(_))
    ));
    assert!(out.iter().all(|&b| b == 0));
}

#[test]
fn a_deterministic_signer_gives_the_same_certificate_twice() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let attrs = [attribute(oid::ID_AT_COMMON_NAME, "Example ECDSA P-256 CA")];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&attrs], &mut name_scratch).unwrap();
    let mut ext_scratch = [0u8; 128];
    let tbs = tbs(
        &[0x7F],
        ECDSA::<P256, SHA256>::algorithm_identifier(),
        name.clone(),
        name,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
        ca_extensions(None, &mut ext_scratch).unwrap(),
    );
    let sign = |signer| {
        let mut der = vec![0u8; 1024];
        let len = sign_tbs_certificate_out(&tbs, signer, &mut der).unwrap();
        der.truncate(len);
        der
    };
    let first = sign(DeterministicKeySigner::new(&sk).unwrap());
    let second = sign(DeterministicKeySigner::new(&sk).unwrap());
    assert_eq!(first, second);
    Certificate::from_der(&first)
        .unwrap()
        .verify_signature(&KeyVerifierProvider::new(&pk))
        .unwrap();
}

#[test]
fn an_ecdsa_p256_self_signed_certificate_verifies_and_openssl_agrees() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let attrs = [attribute(oid::ID_AT_COMMON_NAME, "Example ECDSA P-256 CA")];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&attrs], &mut name_scratch).unwrap();
    let mut ext_scratch = [0u8; 128];
    let tbs = tbs(
        &[0x7F],
        ECDSA::<P256, SHA256>::algorithm_identifier(),
        name.clone(),
        name,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
        ca_extensions(None, &mut ext_scratch).unwrap(),
    );
    let mut der = vec![0u8; 1024];
    let len =
        sign_tbs_certificate_out(&tbs, KeySigner::new(&sk, &mut rng).unwrap(), &mut der).unwrap();
    let der = &der[..len];
    let cert = Certificate::from_der(der).unwrap();
    cert.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    // RFC 5758 Section 3.2: the value is the DER Ecdsa-Sig-Value, a SEQUENCE.
    assert_eq!(cert.signature_value.unused_bits(), 0);
    assert_eq!(cert.signature_value.data()[0], 0x30);
    assert!(cert.signature_value.data().len() <= ECDSA::<P256, SHA256>::MAX_SIGNATURE_VALUE_LEN);

    // The same through OpenSSL, if it is installed: it reads the certificate as
    // ecdsa-with-SHA256 over prime256v1 and verifies the self-signature.
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bc-x509-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let der_path = dir.join("self.der");
    let pem_path = dir.join("self.pem");
    std::fs::write(&der_path, der).unwrap();
    let text = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-noout", "-text", "-in"])
        .arg(&der_path)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("Signature Algorithm: ecdsa-with-SHA256"), "{text}");
    assert!(text.contains("ASN1 OID: prime256v1"), "{text}");
    assert!(text.contains("CA:TRUE"), "{text}");
    assert!(text.contains("Certificate Sign, CRL Sign"), "{text}");
    let to_pem = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-in"])
        .arg(&der_path)
        .arg("-out")
        .arg(&pem_path)
        .status()
        .unwrap();
    assert!(to_pem.success());
    let verify = Command::new("openssl")
        .args(["verify", "-check_ss_sig", "-CAfile"])
        .arg(&pem_path)
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", String::from_utf8_lossy(&verify.stderr));
    assert!(String::from_utf8_lossy(&verify.stdout).contains(": OK"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn signing_refuses_what_a_conforming_ca_may_not_issue() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let attrs = [attribute(oid::ID_AT_COMMON_NAME, "CA")];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&attrs], &mut name_scratch).unwrap();
    let mut empty_scratch = [0u8; 8];
    let empty = Name::from_rdns(&[], &mut empty_scratch).unwrap();
    let mut ext_scratch = [0u8; 128];
    let extensions = ca_extensions(None, &mut ext_scratch).unwrap();
    let spki = ec_subject_public_key_info::<P256>(&point).unwrap();
    let good = tbs(
        &[0x01],
        ECDSA::<P256, SHA256>::algorithm_identifier(),
        name.clone(),
        name.clone(),
        spki.clone(),
        extensions.clone(),
    );
    let mut out = vec![0u8; 1024];
    let sign = |tbs: &TBSCertificate<'_>, out: &mut [u8]| {
        sign_tbs_certificate_out(tbs, KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap(), out)
    };
    assert!(sign(&good, &mut out).is_ok());

    let mut wrong_algorithm = good.clone();
    wrong_algorithm.signature = MLDSA65::algorithm_identifier();
    assert!(matches!(sign(&wrong_algorithm, &mut out), Err(PKIXError::AlgorithmMismatch)));

    let mut empty_issuer = good.clone();
    empty_issuer.issuer = empty;
    assert!(matches!(sign(&empty_issuer, &mut out), Err(PKIXError::InvalidForCreation(_))));

    let mut zero_serial = good.clone();
    zero_serial.serial_number = Int::new(&[0]).unwrap();
    assert!(matches!(sign(&zero_serial, &mut out), Err(PKIXError::InvalidForCreation(_))));

    // The buffer must hold the certificate and the staged signature value.
    let mut small = vec![0u8; 300];
    assert!(matches!(sign(&good, &mut small), Err(PKIXError::ASN1(_))));
    assert!(small.iter().all(|&b| b == 0), "a refused signing leaves the buffer zeroized");
}

#[test]
fn verification_refuses_unused_bits_and_malformed_values() {
    let mut rng = DefaultRNG::default();
    let (pk, _sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let attrs = [attribute(oid::ID_AT_COMMON_NAME, "CA")];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&attrs], &mut name_scratch).unwrap();
    let mut ext_scratch = [0u8; 128];
    let tbs = tbs(
        &[0x01],
        ECDSA::<P256, SHA256>::algorithm_identifier(),
        name.clone(),
        name,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
        ca_extensions(None, &mut ext_scratch).unwrap(),
    );
    let with_unused_bits = Certificate::new(
        tbs.clone(),
        ECDSA::<P256, SHA256>::algorithm_identifier(),
        BitString::new(1, &[0x30, 0x00]).unwrap(),
    );
    let mut der = vec![0u8; 1024];
    let len = with_unused_bits.encode_out(&mut der).unwrap();
    let cert = Certificate::from_der(&der[..len]).unwrap();
    assert!(matches!(
        cert.verify_signature(&KeyVerifierProvider::new(&pk)),
        Err(PKIXError::UnusedBitsInSignature)
    ));
    // Not a DER Ecdsa-Sig-Value.
    let garbage = Certificate::new(
        tbs,
        ECDSA::<P256, SHA256>::algorithm_identifier(),
        BitString::new(0, &[0x30, 0x02, 0x05, 0x00]).unwrap(),
    );
    let len = garbage.encode_out(&mut der).unwrap();
    let cert = Certificate::from_der(&der[..len]).unwrap();
    assert!(matches!(
        cert.verify_signature(&KeyVerifierProvider::new(&pk)),
        Err(PKIXError::Signature(_))
    ));
    // The conversions on their own.
    let raw = [0x11u8; 64];
    let mut value = [0u8; 80];
    let n = ECDSA::<P256, SHA256>::signature_value_out(&raw, &mut value).unwrap();
    let mut back = [0u8; 64];
    assert_eq!(ECDSA::<P256, SHA256>::signature_from_value(&value[..n], &mut back).unwrap(), 64);
    assert_eq!(back, raw);
    let mut short = [0u8; 16];
    assert!(matches!(
        ECDSA::<P256, SHA256>::signature_value_out(&raw, &mut short),
        Err(PKIXError::ASN1(_))
    ));
}
