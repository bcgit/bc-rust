//! Messages made by `sign_data_out` parse back and verify, with the signer named either way and
//! with or without its certificate; their shape matches the RFC 9882 examples'.
#![cfg(all(feature = "ecdsa", feature = "mldsa"))]

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::{AlgorithmOID, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{BitString, Int, OctetString, UTF8String};
use bouncycastle_pkix::cms::{
    CMSError, CertificateChoices, ContentInfo, IssuerAndSerialNumber, SignerIdentifier, oid,
    sign_data_out,
};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::operator::{KeySigner, WithDigest};
use bouncycastle_pkix::x509::algorithms::ml_dsa_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, BasicConstraints, Certificate, Extensions, KeyUsage,
    Name, TBSCertificate, Time, Validity, Version, oid as x509_oid, sign_tbs_certificate_out,
};
use bouncycastle_pqc::mldsa::{MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey, MLDSA65PublicKey};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"signed-data made by bouncycastle-pkix";

/// A self-signed ML-DSA-65 certificate's DER, and its key pair.
fn ml_dsa_certificate(
    rng: &mut DefaultRNG,
) -> (Vec<u8>, MLDSA65PublicKey, bouncycastle_pqc::mldsa::MLDSA65PrivateKey) {
    let (pk, sk) = MLDSA65PrivateKey::generate(rng).unwrap();
    let pk_bytes = pk.encode();
    let cn = [AttributeTypeAndValue {
        r#type: x509_oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("CMS test signer")),
    }];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let mut bc = [0u8; 16];
    let mut ku_bits = [0u8; 2];
    let mut ku = [0u8; 16];
    let extensions = [
        BasicConstraints::ca().to_extension(true, &mut bc).unwrap(),
        KeyUsage::from_bits(KeyUsage::digitalSignature, &mut ku_bits)
            .unwrap()
            .to_extension(true, &mut ku)
            .unwrap(),
    ];
    let mut ext_scratch = [0u8; 64];
    let tbs = TBSCertificate {
        version: Version::V3,
        serial_number: Int::new(&[0x42]).unwrap(),
        signature: MLDSA65::algorithm_identifier(),
        issuer: name.clone(),
        validity: Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        },
        subject: name,
        subject_public_key_info: ml_dsa_subject_public_key_info::<MLDSA65, MLDSA65_SIG_LEN>(
            &pk_bytes,
        )
        .unwrap(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(Extensions::from_slice(&extensions, &mut ext_scratch).unwrap()),
    };
    let mut der = vec![0u8; 16384];
    let len = sign_tbs_certificate_out(&tbs, KeySigner::new(&sk, rng).unwrap(), &mut der).unwrap();
    der.truncate(len);
    (der, pk, sk)
}

#[test]
fn an_ml_dsa_65_signer_with_its_certificate_round_trips() {
    let mut rng = DefaultRNG::default();
    let (cert_der, pk, sk) = ml_dsa_certificate(&mut rng);
    let certificate = Certificate::from_der(&cert_der).unwrap();
    let sid = SignerIdentifier::from_certificate(&certificate);
    // This certificate has no subjectKeyIdentifier extension to be named by.
    assert_eq!(SignerIdentifier::from_certificate_key_identifier(&certificate).unwrap(), None);
    assert_eq!(
        sid,
        SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: certificate.tbs().issuer.clone(),
            serial_number: certificate.tbs().serial_number.clone(),
        })
    );
    let mut out = vec![0u8; 32768];
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let len = sign_data_out(CONTENT, &sid, Some(&certificate), signer, &mut out).unwrap();
    let der = &out[..len];

    let info = ContentInfo::from_ber(der, &mut []).unwrap();
    assert_eq!(info.content_type, oid::ID_SIGNED_DATA);
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.version, 1);
    assert_eq!(signed.content(), Some(CONTENT));
    assert_eq!(signed.encap_content_info.e_content_type, oid::ID_DATA);
    let digests: Vec<_> = signed.digest_algorithms.iter().map(|a| a.unwrap()).collect();
    assert_eq!(digests.len(), 1);
    assert_eq!(digests[0].algorithm.as_bytes(), &SHA512::OID_DER[2..]);
    assert!(digests[0].parameters.is_none());

    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer.version, 1);
    assert_eq!(signer.sid, sid);
    assert_eq!(signer.digest_algorithm, digests[0]);
    assert_eq!(signer.signature_algorithm, MLDSA65::algorithm_identifier());
    assert_eq!(signer.signature.as_bytes().len(), MLDSA65_SIG_LEN);
    let attributes = signer.signed_attrs.as_ref().unwrap();
    let types: Vec<_> = attributes.iter().map(|a| a.unwrap().attr_type).collect();
    assert_eq!(
        types,
        [oid::ID_CONTENT_TYPE, oid::ID_AA_CMS_ALGORITHM_PROTECTION, oid::ID_MESSAGE_DIGEST]
    );
    assert_eq!(attributes.content_type().unwrap(), oid::ID_DATA);
    assert_eq!(attributes.message_digest().unwrap().as_bytes().len(), 64);

    // The certificate travels with the message and the signer's identifier finds it.
    let found = signed.find_certificate(&signer.sid).unwrap().unwrap();
    assert_eq!(found, certificate);
    let spki = &found.tbs().subject_public_key_info;
    let key = MLDSA65PublicKey::from_bytes(spki.subject_public_key.data()).unwrap();
    assert_eq!(key, pk);
    signer
        .verify::<SHA512, _>(
            &signed.encap_content_info.e_content_type,
            CONTENT,
            &KeyVerifierProvider::new(&key),
        )
        .unwrap();
    assert_eq!(
        signer.verify::<SHA512, _>(
            &signed.encap_content_info.e_content_type,
            b"other",
            &KeyVerifierProvider::new(&key)
        ),
        Err(CMSError::MessageDigestMismatch)
    );
    // The digest can be chosen explicitly: SHA-384 is in RFC 9882's table for ML-DSA-65.
    let signer = WithDigest::<bouncycastle_digest::sha2::SHA384, _>::new(
        KeySigner::new(&sk, &mut rng).unwrap(),
    );
    let len = sign_data_out(CONTENT, &sid, None, signer, &mut out).unwrap();
    let signed = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(
        signer.digest_algorithm.algorithm.as_bytes(),
        &bouncycastle_digest::sha2::SHA384::OID_DER[2..]
    );
    signer
        .verify::<bouncycastle_digest::sha2::SHA384, _>(
            &oid::ID_DATA,
            CONTENT,
            &KeyVerifierProvider::new(&pk),
        )
        .unwrap();
    assert_eq!(
        signer.verify::<SHA512, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    // A buffer too small for the message plus the staged signature value.
    let mut small = vec![0u8; len];
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    assert!(matches!(
        sign_data_out(CONTENT, &sid, Some(&certificate), signer, &mut small),
        Err(CMSError::ASN1(_))
    ));
    assert!(small.iter().all(|&b| b == 0));
}

#[test]
fn an_ecdsa_signer_by_subject_key_identifier_without_certificate() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let ski = [0xAB; 20];
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&ski));
    let mut out = vec![0u8; 1024];
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let len = sign_data_out(CONTENT, &sid, None, signer, &mut out).unwrap();
    let signed = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    // Section 5.1: version 3 when a SignerInfo is version 3.
    assert_eq!(signed.version, 3);
    assert!(signed.certificates.is_none());
    assert_eq!(signed.certificates().count(), 0);
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer.version, 3);
    assert_eq!(signer.sid, sid);
    assert_eq!(signed.find_certificate(&signer.sid).unwrap(), None);
    // The signature value is RFC 3279's DER SEQUENCE.
    assert_eq!(signer.signature.as_bytes()[0], 0x30);
    signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)).unwrap();
    let _ = BitString::new(0, &[0]).unwrap();
}

/// Two signers of different algorithms, keys, digests and identifier forms in one message:
/// the message is version 3, lists both digest algorithms once each in DER order, carries the
/// ML-DSA signer's certificate, and both signers verify.
#[test]
fn two_signers_of_different_algorithms() {
    use bouncycastle_pkix::cms::SignedDataBuilder;
    let mut rng = DefaultRNG::default();
    let (cert_der, ml_pk, ml_sk) = ml_dsa_certificate(&mut rng);
    let certificate = Certificate::from_der(&cert_der).unwrap();
    let ml_sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: certificate.tbs().issuer.clone(),
        serial_number: certificate.tbs().serial_number.clone(),
    });
    let (ec_pk, ec_sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let ski = [0x5A; 20];
    let ec_sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&ski));

    let mut scratch = vec![0u8; 16384];
    let certificates = [certificate.clone()];
    let mut builder =
        SignedDataBuilder::<4>::new_bounded(CONTENT, &mut scratch).with_certificates(&certificates);
    builder.add_signer(&ml_sid, KeySigner::new(&ml_sk, &mut rng).unwrap()).unwrap();
    builder.add_signer(&ec_sid, KeySigner::new(&ec_sk, &mut rng).unwrap()).unwrap();
    let mut out = vec![0u8; 32768];
    let len = builder.finish_out(&mut out).unwrap();

    let signed = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.version, 3);
    assert_eq!(signed.content(), Some(CONTENT));
    // SHA-256's identifier sorts before SHA-512's (..2.1 against ..2.3).
    let digests: Vec<_> =
        signed.digest_algorithms.iter().map(|a| a.unwrap().algorithm.to_string()).collect();
    assert_eq!(digests, ["2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.3"]);
    assert_eq!(signed.certificates().count(), 1);
    let signers: Vec<_> = signed.signers().map(|s| s.unwrap()).collect();
    assert_eq!(signers.len(), 2);
    for signer in &signers {
        match &signer.sid {
            SignerIdentifier::IssuerAndSerialNumber(_) => {
                assert_eq!(signer.version, 1);
                let found = signed.find_certificate(&signer.sid).unwrap().unwrap();
                let spki = &found.tbs().subject_public_key_info;
                let key = MLDSA65PublicKey::from_bytes(spki.subject_public_key.data()).unwrap();
                assert_eq!(key, ml_pk);
                signer
                    .verify::<SHA512, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&key))
                    .unwrap();
            }
            SignerIdentifier::SubjectKeyIdentifier(id) => {
                assert_eq!(signer.version, 3);
                assert_eq!(id.as_bytes(), &ski);
                signer
                    .verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&ec_pk))
                    .unwrap();
            }
        }
    }

    // Two signers under one digest algorithm list it once; a third signer past the bound is
    // refused and the message is unchanged.
    let (pk2, sk2) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut scratch = vec![0u8; 4096];
    let mut builder = SignedDataBuilder::<2>::new_bounded(CONTENT, &mut scratch);
    builder.add_signer(&ec_sid, KeySigner::new(&ec_sk, &mut rng).unwrap()).unwrap();
    let other = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[1; 20]));
    builder.add_signer(&other, KeySigner::new(&sk2, &mut rng).unwrap()).unwrap();
    assert!(matches!(
        builder.add_signer(&other, KeySigner::new(&sk2, &mut rng).unwrap()),
        Err(CMSError::ASN1(_))
    ));
    let len = builder.finish_out(&mut out).unwrap();
    let signed = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.digest_algorithms.len(), 1);
    assert_eq!(signed.signers().count(), 2);
    let keys = [(&ski[..], &ec_pk), (&[1u8; 20][..], &pk2)];
    for signer in signed.signers() {
        let signer = signer.unwrap();
        let SignerIdentifier::SubjectKeyIdentifier(id) = &signer.sid else { panic!() };
        let (_, key) = keys.iter().find(|(k, _)| *k == id.as_bytes()).unwrap();
        signer
            .verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(*key))
            .unwrap();
    }
    // Certificates are written in the order given, whichever way round that is.
    let (other_der, _, _) = ml_dsa_certificate(&mut rng);
    let other = Certificate::from_der(&other_der).unwrap();
    for pair in [[certificate.clone(), other.clone()], [other, certificate.clone()]] {
        let mut scratch = vec![0u8; 4096];
        let builder =
            SignedDataBuilder::<2>::new_bounded(CONTENT, &mut scratch).with_certificates(&pair);
        let mut out = vec![0u8; 16384];
        let len = builder.finish_out(&mut out).unwrap();
        let info = ContentInfo::from_ber(&out[..len], &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let read: Vec<_> = signed.certificates.as_ref().unwrap().iter().collect();
        assert_eq!(read.len(), 2);
        for (read, given) in read.iter().zip(&pair) {
            let Ok(CertificateChoices::Certificate(read)) = read else { panic!() };
            assert_eq!(read, given);
        }
    }
}
