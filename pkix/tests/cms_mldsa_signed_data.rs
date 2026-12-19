//! The signed-data examples of RFC 9882 (bc-test-data/pkix/cms/mldsa, one per parameter set,
//! "with a single ML-DSA signer, with signed attributes included"): each decodes, its signer
//! verifies with the key from the matching certificate, re-encodes to its input, and fails to
//! verify once the content, an attribute or the signature is changed.
#![cfg(feature = "mldsa")]

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, VerifyingKey};
use bouncycastle_core::traits::{AlgorithmOID, HashOneShot, KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_pkix::asn1::{Encode, encode_to_slice};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignerIdentifier, oid};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate};
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA44PublicKey, MLDSA65, MLDSA65_PK_LEN,
    MLDSA65_SIG_LEN, MLDSA65PrivateKey, MLDSA65PublicKey, MLDSA87, MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
    MLDSA87PublicKey,
};
use bouncycastle_rng::DefaultRNG;
use common::{seq, set, tlv};

fn check<A, PK, const SIG_LEN: usize, const PK_LEN: usize>(n: u8)
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    PK: VerifyingKey<A, SIG_LEN> + PublicKey<PK_LEN>,
{
    let (der, cert_der) = common::mldsa_vector(n);
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    assert_eq!(info.content_type, oid::ID_SIGNED_DATA);
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.version, 1);

    // RFC 9882 Section 3.3: SHA-512 with no parameters.
    let digests: Vec<_> = signed.digest_algorithms.iter().map(|a| a.unwrap()).collect();
    assert_eq!(digests.len(), 1);
    assert_eq!(digests[0].algorithm.as_bytes(), &SHA512::OID_DER[2..]);
    assert!(digests[0].parameters.is_none());

    // id-data content, encapsulated.
    assert_eq!(signed.encap_content_info.e_content_type, oid::ID_DATA);
    let content = signed.content().unwrap();
    assert!(content.starts_with(b"ML-DSA-"), "{:?}", String::from_utf8_lossy(content));
    assert!(signed.certificates.is_none() && signed.crls.is_none());

    // One signer, named by issuer and serial number, which the certificate matches.
    let signers: Vec<_> = signed.signers().map(|s| s.unwrap()).collect();
    assert_eq!(signers.len(), 1);
    let signer = &signers[0];
    assert_eq!(signer.version, 1);
    let certificate = Certificate::from_der(&cert_der).unwrap();
    let SignerIdentifier::IssuerAndSerialNumber(ias) = &signer.sid else { panic!("sid form") };
    assert_eq!(ias.issuer, certificate.tbs().issuer);
    assert_eq!(ias.serial_number, certificate.tbs().serial_number);
    assert_eq!(signer.signature_algorithm, A::algorithm_identifier());
    assert_eq!(signer.digest_algorithm, digests[0]);
    assert!(signer.unsigned_attrs.is_none());

    // The two required signed attributes, in DER order, with the content's SHA-512.
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert_eq!(attributes.len(), 2);
    let types: Vec<_> = attributes.iter().map(|a| a.unwrap().attr_type).collect();
    assert_eq!(types, [oid::ID_CONTENT_TYPE, oid::ID_MESSAGE_DIGEST]);
    assert_eq!(attributes.content_type().unwrap(), oid::ID_DATA);
    let mut digest = [0u8; 64];
    SHA512::hash_out(content, &mut digest);
    assert_eq!(attributes.message_digest().unwrap().as_bytes(), &digest);
    // The bytes the signature covers: the SET tag over the same contents.
    let mut for_signature = vec![0u8; attributes.contents().len() + 6];
    let len = attributes.der_for_signature(&mut for_signature).unwrap();
    assert_eq!(for_signature[0], 0x31);
    assert!(for_signature[..len].ends_with(attributes.contents()));
    assert_eq!(len, set(&[attributes.contents()]).len());

    // Verifies with the certificate's key.
    let spki = &certificate.tbs().subject_public_key_info;
    let pk = PK::from_bytes(spki.subject_public_key.data()).unwrap();
    let e_content_type = &signed.encap_content_info.e_content_type;
    signer.verify::<SHA512, _>(e_content_type, content, &KeyVerifierProvider::new(&pk)).unwrap();

    // Re-encodes to the input.
    let mut out = vec![0u8; der.len()];
    assert_eq!(info.encoded_len().unwrap(), der.len());
    assert_eq!(encode_to_slice(&info, &mut out).unwrap(), &der[..]);

    // The checks, one at a time.
    let mut other_content = content.to_vec();
    other_content[0] ^= 0x01;
    assert_eq!(
        signer.verify::<SHA512, _>(e_content_type, &other_content, &KeyVerifierProvider::new(&pk)),
        Err(CMSError::MessageDigestMismatch)
    );
    assert_eq!(
        signer.verify::<SHA512, _>(&oid::ID_SIGNED_DATA, content, &KeyVerifierProvider::new(&pk)),
        Err(CMSError::ContentTypeMismatch)
    );
    assert_eq!(
        signer.verify::<SHA384, _>(e_content_type, content, &KeyVerifierProvider::new(&pk)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    // A flipped bit of the signature, which sits at the end of the message.
    let mut bad = der.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    let bad_signer = ContentInfo::from_ber(&bad, &mut []).unwrap().signed_data().unwrap();
    let bad_signer = bad_signer.signers().next().unwrap().unwrap();
    assert!(matches!(
        bad_signer.verify::<SHA512, _>(e_content_type, content, &KeyVerifierProvider::new(&pk)),
        Err(CMSError::Signature(_))
    ));
    // A flipped bit inside the signed attributes (the first content octet).
    let mut bad = der.clone();
    let at =
        der.windows(attributes.contents().len()).position(|w| w == attributes.contents()).unwrap();
    bad[at + 2] ^= 0x01;
    let info = ContentInfo::from_ber(&bad, &mut []).unwrap();
    let bad_signed = info.signed_data().unwrap();
    let bad_signer = bad_signed.signers().next().unwrap().unwrap();
    assert!(
        bad_signer
            .verify::<SHA512, _>(e_content_type, content, &KeyVerifierProvider::new(&pk))
            .is_err()
    );
}

#[test]
fn ml_dsa_44() {
    check::<MLDSA44, MLDSA44PublicKey, MLDSA44_SIG_LEN, MLDSA44_PK_LEN>(44);
}

#[test]
fn ml_dsa_65() {
    check::<MLDSA65, MLDSA65PublicKey, MLDSA65_SIG_LEN, MLDSA65_PK_LEN>(65);
}

#[test]
fn ml_dsa_87() {
    check::<MLDSA87, MLDSA87PublicKey, MLDSA87_SIG_LEN, MLDSA87_PK_LEN>(87);
}

/// A key of another algorithm is refused before any cryptography runs.
#[test]
fn the_signature_algorithm_must_match_the_key() {
    let (der, cert_der) = common::mldsa_vector(65);
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let certificate = Certificate::from_der(&cert_der).unwrap();
    let spki = &certificate.tbs().subject_public_key_info;
    // The ML-DSA-65 key bytes do not make an ML-DSA-44 key; a 44 key from the 44 vector does.
    assert!(MLDSA44PublicKey::from_bytes(spki.subject_public_key.data()).is_err());
    let (_, cert44) = common::mldsa_vector(44);
    let cert44 = Certificate::from_der(&cert44).unwrap();
    let pk44 = MLDSA44PublicKey::from_bytes(
        cert44.tbs().subject_public_key_info.subject_public_key.data(),
    )
    .unwrap();
    assert_eq!(
        signer.verify::<SHA512, _>(
            &signed.encap_content_info.e_content_type,
            signed.content().unwrap(),
            &KeyVerifierProvider::new(&pk44)
        ),
        Err(CMSError::SignatureAlgorithmMismatch)
    );
}

/// The same message with the signer's certificate in the `certificates` field is found by
/// its issuer and serial number and by its subject key identifier.
#[test]
fn the_signers_certificate_is_found_in_the_certificate_set() {
    let (der, cert_der) = common::mldsa_vector(65);
    let original = ContentInfo::from_ber(&der, &mut []).unwrap();
    let signed = original.signed_data().unwrap();
    // Rebuild the SignedData with `[0] IMPLICIT CertificateSet` holding the certificate.
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(0x02, &[signed.version]));
    let mut digest_algorithms = vec![0u8; 64];
    let n = encode_to_slice(&signed.digest_algorithms, &mut digest_algorithms).unwrap().len();
    body.extend_from_slice(&digest_algorithms[..n]);
    let mut encap = vec![0u8; 256];
    let n = encode_to_slice(&signed.encap_content_info, &mut encap).unwrap().len();
    body.extend_from_slice(&encap[..n]);
    body.extend_from_slice(&tlv(0xA0, &cert_der));
    let mut signer_infos = vec![0u8; der.len()];
    let n = encode_to_slice(&signed.signer_infos, &mut signer_infos).unwrap().len();
    body.extend_from_slice(&signer_infos[..n]);
    let message = seq(&[
        &oid::ID_SIGNED_DATA.as_bytes().iter().fold(vec![0x06, 9], |mut v, b| {
            v.push(*b);
            v
        }),
        &tlv(0xA0, &seq(&[&body])),
    ]);

    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let certificates: Vec<_> = signed.certificates().map(|c| c.unwrap()).collect();
    assert_eq!(certificates.len(), 1);
    let signer = signed.signers().next().unwrap().unwrap();
    let found = signed.find_certificate(&signer.sid).unwrap().unwrap();
    assert_eq!(found, certificates[0]);
    // By subject key identifier: the certificate's extension value.
    let extension = certificates[0]
        .tbs()
        .extensions
        .as_ref()
        .unwrap()
        .get(&bouncycastle_pkix::x509::oid::ID_CE_SUBJECT_KEY_IDENTIFIER)
        .unwrap()
        .unwrap();
    let ski: bouncycastle_pkix::asn1::OctetString<'_> = extension.value().unwrap();
    let by_ski = SignerIdentifier::SubjectKeyIdentifier(ski.clone());
    assert_eq!(signed.find_certificate(&by_ski).unwrap(), Some(certificates[0].clone()));
    assert_eq!(
        SignerIdentifier::from_certificate_key_identifier(&certificates[0]).unwrap(),
        Some(by_ski.clone())
    );
    let other =
        SignerIdentifier::SubjectKeyIdentifier(bouncycastle_pkix::asn1::OctetString::new(&[1, 2]));
    assert_eq!(signed.find_certificate(&other).unwrap(), None);
    // The signer still verifies with the key from the found certificate.
    let spki = &found.tbs().subject_public_key_info;
    let pk = MLDSA65PublicKey::from_bytes(spki.subject_public_key.data()).unwrap();
    signer
        .verify::<SHA512, _>(
            &signed.encap_content_info.e_content_type,
            signed.content().unwrap(),
            &KeyVerifierProvider::new(&pk),
        )
        .unwrap();
    let _ = AlgorithmIdentifier::new(oid::ID_DATA);
}

/// RFC 9882 Section 3.3: "When processing a SignerInfo signed using ML-DSA, if no signed
/// attributes are present, implementations MUST ignore the content of the digestAlgorithm
/// field." A signer built here over the content, naming SHA-512 as it "MUST", SHA-256, and
/// SHA-256 with parameters no digest identifier has.
#[test]
fn without_signed_attributes_the_digest_algorithm_is_ignored() {
    const CONTENT: &[u8] = b"ML-DSA-65 over the content";
    let (pk, sk) = MLDSA65PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let signature = sk.sign_deterministic(CONTENT, &[]).unwrap();
    let cn = seq(&[&common::oid(&[0x55, 0x04, 0x03]), &tlv(0x0C, b"CA")]);
    let sid = seq(&[&seq(&[&set(&[&cn])]), &tlv(0x02, &[0x07])]);
    let signature_algorithm =
        common::algorithm(MLDSA65::algorithm_identifier().algorithm.as_bytes());
    let message = |digest: &[u8]| {
        let signer =
            seq(&[&tlv(0x02, &[1]), &sid, digest, &signature_algorithm, &tlv(0x04, &signature)]);
        let encap = seq(&[&common::oid(oid::ID_DATA.as_bytes()), &tlv(0xA0, &tlv(0x04, CONTENT))]);
        let signed = seq(&[
            &tlv(0x02, &[1]),
            &set(&[&common::algorithm(&SHA512::OID_DER[2..])]),
            &encap,
            &set(&[&signer]),
        ]);
        seq(&[&common::oid(oid::ID_SIGNED_DATA.as_bytes()), &tlv(0xA0, &signed)])
    };
    let provider = KeyVerifierProvider::new(&pk);
    let sha256 = common::oid(&SHA256::OID_DER[2..]);
    for digest in [
        common::algorithm(&SHA512::OID_DER[2..]),
        seq(&[&sha256]),
        seq(&[&sha256, &tlv(0x04, &[])]),
    ] {
        let der = message(&digest);
        let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        assert!(signer.signed_attrs.is_none());
        signed.verify_signer(&signer, &provider).unwrap();
        signer.verify::<SHA384, _>(&oid::ID_DATA, CONTENT, &provider).unwrap();
        assert!(matches!(
            signer.verify::<SHA512, _>(&oid::ID_DATA, b"other", &provider),
            Err(CMSError::Signature(_))
        ));
    }
}
