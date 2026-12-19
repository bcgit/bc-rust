//! Signed-data messages built by hand around ECDSA P-256 signatures made here: one signer
//! with signed attributes (the signature over the attributes under the SET tag, RFC 5652
//! Section 5.4) and one without (the signature over the content).
#![cfg(feature = "ecdsa")]

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::signature_key::OneShotSigningKey;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::{AlgorithmOID, HashOneShot, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSA;
use bouncycastle_ec::ecdsa::der;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignerIdentifier, oid};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::x509::oid as x509_oid;
use bouncycastle_rng::DefaultRNG;
use common::{algorithm, oid as oid_tlv, seq, set, tlv};

type Algorithm = ECDSA<P256, SHA256>;
const CONTENT: &[u8] = b"hello, CMS";

fn issuer_and_serial() -> Vec<u8> {
    let cn = seq(&[&oid_tlv(x509_oid::ID_AT_COMMON_NAME.as_bytes()), &tlv(0x0C, b"CA")]);
    seq(&[&seq(&[&set(&[&cn])]), &tlv(0x02, &[0x07])])
}

/// The two attributes in DER order (content-type's encoding is the shorter).
fn signed_attributes_contents(digest: &[u8]) -> Vec<u8> {
    let content_type = seq(&[
        &oid_tlv(oid::ID_CONTENT_TYPE.as_bytes()),
        &set(&[&oid_tlv(oid::ID_DATA.as_bytes())]),
    ]);
    let message_digest =
        seq(&[&oid_tlv(oid::ID_MESSAGE_DIGEST.as_bytes()), &set(&[&tlv(0x04, digest)])]);
    [content_type, message_digest].concat()
}

fn ecdsa_signature_der(sk: &ECDSAPrivateKey<P256, SHA256>, message: &[u8]) -> Vec<u8> {
    let mut raw = [0u8; 64];
    sk.sign_out(message, (), &mut DefaultRNG::default(), &mut raw).unwrap();
    let mut out = vec![0u8; der::max_len(32)];
    let n = der::encode(&raw, &mut out).unwrap();
    out.truncate(n);
    out
}

fn signer_info(
    sk: &ECDSAPrivateKey<P256, SHA256>,
    attrs: Option<&[u8]>,
    digest_params: &[u8],
) -> Vec<u8> {
    let signature = match attrs {
        Some(contents) => ecdsa_signature_der(sk, &set(&[contents])),
        None => ecdsa_signature_der(sk, CONTENT),
    };
    let mut parts: Vec<Vec<u8>> = vec![
        tlv(0x02, &[1]),
        issuer_and_serial(),
        seq(&[&oid_tlv(&SHA256::OID_DER[2..]), digest_params]),
    ];
    if let Some(contents) = attrs {
        parts.push(tlv(0xA0, contents));
    }
    parts.push(algorithm(x509_oid::ECDSA_WITH_SHA256.as_bytes()));
    parts.push(tlv(0x04, &signature));
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn message(signer: &[u8], content: Option<&[u8]>) -> Vec<u8> {
    let mut encap = vec![oid_tlv(oid::ID_DATA.as_bytes())];
    if let Some(content) = content {
        encap.push(tlv(0xA0, &tlv(0x04, content)));
    }
    let encap_refs: Vec<&[u8]> = encap.iter().map(Vec::as_slice).collect();
    let signed_data = seq(&[
        &tlv(0x02, &[1]),
        &set(&[&algorithm(&SHA256::OID_DER[2..])]),
        &seq(&encap_refs),
        &set(&[signer]),
    ]);
    seq(&[&oid_tlv(oid::ID_SIGNED_DATA.as_bytes()), &tlv(0xA0, &signed_data)])
}

fn keys() -> (ECDSAPublicKey<P256, SHA256>, ECDSAPrivateKey<P256, SHA256>) {
    ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap()
}

#[test]
fn a_signer_with_signed_attributes_verifies() {
    let (pk, sk) = keys();
    let mut digest = [0u8; 32];
    SHA256::hash_out(CONTENT, &mut digest);
    let contents = signed_attributes_contents(&digest);
    let der = message(&signer_info(&sk, Some(&contents), &[]), Some(CONTENT));

    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.content(), Some(CONTENT));
    let signer = signed.signers().next().unwrap().unwrap();
    assert!(matches!(signer.sid, SignerIdentifier::IssuerAndSerialNumber(_)));
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert_eq!(attributes.contents(), &contents[..]);
    assert_eq!(attributes.message_digest().unwrap().as_bytes(), &digest);
    signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)).unwrap();

    // Another key, the wrong hash, another content.
    let (other, _) = keys();
    assert!(matches!(
        signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&other)),
        Err(CMSError::Signature(_))
    ));
    assert_eq!(
        signer.verify::<SHA512, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    assert_eq!(
        signer.verify::<SHA256, _>(&oid::ID_DATA, b"other", &KeyVerifierProvider::new(&pk)),
        Err(CMSError::MessageDigestMismatch)
    );
    // The same signer verifies the content given externally too.
    let detached = message(&signer_info(&sk, Some(&contents), &[]), None);
    let signed = ContentInfo::from_ber(&detached, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.content(), None);
    let signer = signed.signers().next().unwrap().unwrap();
    signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)).unwrap();
}

#[test]
fn null_digest_parameters_are_accepted() {
    let (pk, sk) = keys();
    let mut digest = [0u8; 32];
    SHA256::hash_out(CONTENT, &mut digest);
    let contents = signed_attributes_contents(&digest);
    let der = message(&signer_info(&sk, Some(&contents), &[0x05, 0x00]), Some(CONTENT));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)).unwrap();
    // Other parameters are not.
    let der = message(&signer_info(&sk, Some(&contents), &[0x04, 0x00]), Some(CONTENT));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(
        signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
}

#[test]
fn a_signer_without_signed_attributes_signs_the_content() {
    let (pk, sk) = keys();
    let der = message(&signer_info(&sk, None, &[]), Some(CONTENT));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert!(signer.signed_attrs.is_none());
    signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)).unwrap();
    assert!(matches!(
        signer.verify::<SHA256, _>(&oid::ID_DATA, b"other", &KeyVerifierProvider::new(&pk)),
        Err(CMSError::Signature(_))
    ));
    // The signature algorithm must be the one asked for.
    assert_eq!(
        signer.verify::<SHA256, _>(
            &oid::ID_DATA,
            CONTENT,
            &KeyVerifierProvider::new(
                &ECDSAPublicKey::<P256, SHA512>::from_bytes(&pk.encode()).unwrap()
            )
        ),
        Err(CMSError::SignatureAlgorithmMismatch)
    );
    // And the digest algorithm the signer's, though no attribute holds a digest: another
    // hash asked for, another named by the signer, and parameters that are not NULL.
    let provider = KeyVerifierProvider::new(&pk);
    assert_eq!(
        signer.verify::<SHA512, _>(&oid::ID_DATA, CONTENT, &provider),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    signed.verify_signer(&signer, &provider).unwrap();
    // The signer's digestAlgorithm is the last id-sha256 of the message; the signature
    // does not cover it.
    let sha256 = SHA256::OID_DER;
    let at = der.windows(sha256.len()).rposition(|w| w == sha256).unwrap();
    let mut renamed = der.clone();
    renamed[at..at + sha256.len()].copy_from_slice(SHA512::OID_DER);
    let signed = ContentInfo::from_ber(&renamed, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer.digest_algorithm.algorithm.to_string(), "2.16.840.1.101.3.4.2.3");
    assert_eq!(signed.verify_signer(&signer, &provider), Err(CMSError::DigestAlgorithmMismatch));
    assert_eq!(
        signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &provider),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    for (parameters, accepted) in [(&[0x05, 0x00][..], true), (&[0x04, 0x00][..], false)] {
        let der = message(&signer_info(&sk, None, parameters), Some(CONTENT));
        let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let result = signed.verify_signer(&signer, &provider);
        let expected = if accepted { Ok(()) } else { Err(CMSError::DigestAlgorithmMismatch) };
        assert_eq!(result, expected, "{parameters:02x?}");
    }
    assert_eq!(Algorithm::MAX_SIGNATURE_VALUE_LEN, der::max_len(32));
}
