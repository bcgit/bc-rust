//! Signed-data messages signed with RSA keys through the `operator` module's bindings:
//! RSASSA-PKCS1-v1_5 with SHA-256, under `sha256WithRSAEncryption` with NULL parameters
//! (RFC 5754 Section 3.2), and RSASSA-PSS with SHA-256, under `id-RSASSA-PSS` with its
//! parameters (RFC 4056 Section 3: "signatureAlgorithm MUST contain id-RSASSA-PSS"), each
//! verified, and refused over other content.
#![cfg(feature = "rsa")]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_modexp::rsa::RSAPrivateKey;
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256};
use bouncycastle_pkix::asn1::{Null, OctetString};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, RSAEncryptionSigner, SignedDataBuilder, SignerAttributes,
    SignerIdentifier,
};
use bouncycastle_pkix::operator::PKIXSignatureAlgorithm;
use bouncycastle_pkix::operator::{
    ContentSigner, ContentVerifierProvider, DeterministicKeySigner, KeySigner, KeyVerifierProvider,
    WithDigest,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, oid as x509_oid};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"hello, CMS";

/// One signer's message over `CONTENT`, verified with `provider`, and its identifier.
fn round_trip<S, P>(signer: S, provider: &P) -> AlgorithmIdentifier<'static>
where
    S: ContentSigner,
    P: ContentVerifierProvider,
{
    let expected = signer.algorithm_identifier();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5A; 20]));
    let mut scratch = vec![0u8; 2048];
    let mut builder = SignedDataBuilder::<1>::new_bounded(CONTENT, &mut scratch);
    builder.add_signer(&sid, signer).unwrap();
    let mut message = vec![0u8; 2048];
    let len = builder.finish_out(&mut message).unwrap();

    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let content_type = &signed.encap_content_info.e_content_type;
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer.signature_algorithm, expected);
    assert_eq!(signer.signature.as_bytes().len(), 256);
    signer.verify::<SHA256, _>(content_type, signed.content().unwrap(), provider).unwrap();
    assert!(matches!(
        signer.verify::<SHA256, _>(content_type, b"hello, CMs", provider),
        Err(CMSError::MessageDigestMismatch)
    ));
    expected
}

#[test]
fn rsa_signers_round_trip() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::generate(&mut rng).unwrap();
    let written =
        round_trip(DeterministicKeySigner::new(&sk).unwrap(), &KeyVerifierProvider::new(&pk));
    assert_eq!(written.algorithm, x509_oid::SHA256_WITH_RSA_ENCRYPTION);
    assert_eq!(written.parameters, Some(AlgorithmParameters::Null(Null)));

    let pss_sk = sk.components().key::<RSA2048_PSS_SHA256>();
    let pss_pk = pss_sk.pub_key().unwrap();
    let written =
        round_trip(KeySigner::new(&pss_sk, &mut rng).unwrap(), &KeyVerifierProvider::new(&pss_pk));
    assert_eq!(written, RSA2048_PSS_SHA256::algorithm_identifier());
    assert_eq!(written.algorithm, x509_oid::ID_RSASSA_PSS);

    // A key of the other scheme does not serve the signer's identifier.
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5A; 20]));
    let mut scratch = vec![0u8; 2048];
    let mut builder = SignedDataBuilder::<1>::new_bounded(CONTENT, &mut scratch);
    builder.add_signer(&sid, DeterministicKeySigner::new(&sk).unwrap()).unwrap();
    let mut message = vec![0u8; 2048];
    let len = builder.finish_out(&mut message).unwrap();
    let info = ContentInfo::from_ber(&message[..len], &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert!(
        signer
            .verify::<SHA256, _>(
                &signed.encap_content_info.e_content_type,
                CONTENT,
                &KeyVerifierProvider::new(&pss_pk),
            )
            .is_err()
    );
}

/// `message` with its one `sha256WithRSAEncryption` (pkcs-1 11) rewritten as `rsaEncryption`
/// (pkcs-1 1), as OpenSSL and others write an RSA signer; the signature does not cover the
/// identifier, and `digest` replaces the last arc of the one `id-sha256`.
fn as_rsa_encryption(message: &[u8], digest_arc: u8) -> Vec<u8> {
    const PKCS1: [u8; 10] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01];
    const HASHALGS: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
    let mut out = message.to_vec();
    let at: Vec<usize> =
        (0..out.len() - 10).filter(|&i| out[i..i + 10] == PKCS1 && out[i + 10] == 0x0B).collect();
    assert_eq!(at.len(), 1);
    out[at[0] + 10] = 0x01;
    // The SignerInfo's digestAlgorithm is the last id-sha256; the first is SignedData's.
    let at = (0..out.len() - 10).rfind(|&i| out[i..i + 10] == HASHALGS && out[i + 10] == 0x01);
    out[at.unwrap() + 10] = digest_arc;
    out
}

/// RFC 3370 Section 3.2: `rsaEncryption` names the signature whatever the digest, so the
/// digest is the signer's `digestAlgorithm`.
#[test]
fn rsa_encryption_is_read_with_the_signers_digest() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::generate(&mut rng).unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5A; 20]));
    let mut scratch = vec![0u8; 2048];
    let mut builder = SignedDataBuilder::<1>::new_bounded(CONTENT, &mut scratch);
    // Without the algorithm protection attribute, which is signed and names the identifier.
    let unprotected = SignerAttributes::new().without_algorithm_protection();
    let signer = DeterministicKeySigner::new(&sk).unwrap();
    builder.add_signer_with_attributes(&sid, signer, &unprotected).unwrap();
    let mut message = vec![0u8; 2048];
    let len = builder.finish_out(&mut message).unwrap();
    let provider = KeyVerifierProvider::new(&pk);

    let rewritten = as_rsa_encryption(&message[..len], 0x01);
    let info = ContentInfo::from_ber(&rewritten, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let content_type = &signed.encap_content_info.e_content_type;
    let signer = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer.signature_algorithm.algorithm, x509_oid::RSA_ENCRYPTION);
    signer.verify::<SHA256, _>(content_type, CONTENT, &provider).unwrap();
    assert!(matches!(
        signer.verify::<SHA256, _>(content_type, b"hello, CMs", &provider),
        Err(CMSError::MessageDigestMismatch)
    ));
    // A PSS key is not served by it.
    let pss_pk = sk.components().key::<RSA2048_PSS_SHA256>().pub_key().unwrap();
    assert!(matches!(
        signer.verify::<SHA256, _>(content_type, CONTENT, &KeyVerifierProvider::new(&pss_pk)),
        Err(CMSError::SignatureAlgorithmMismatch)
    ));

    // The signer's digest is part of the algorithm: id-sha384 there makes it
    // sha384WithRSAEncryption, which this key's algorithm is not, and a digest that is
    // none of RFC 5754's is refused.
    for (arc, error) in
        [(0x02, CMSError::SignatureAlgorithmMismatch), (0x09, CMSError::DigestAlgorithmMismatch)]
    {
        let rewritten = as_rsa_encryption(&message[..len], arc);
        let info = ContentInfo::from_ber(&rewritten, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let result = signer.verify::<SHA256, _>(content_type, CONTENT, &provider);
        assert_eq!(result.map_err(|e| format!("{e:?}")), Err(format!("{error:?}")));
    }

    // Its parameters are NULL: with the NULL made a zero-length OCTET STRING, refused.
    let mut rewritten = as_rsa_encryption(&message[..len], 0x01);
    let at = (0..rewritten.len() - 13)
        .find(|&i| {
            rewritten[i..i + 13] == [6, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1, 5, 0]
        })
        .unwrap();
    rewritten[at + 11] = 0x04;
    let info = ContentInfo::from_ber(&rewritten, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert!(matches!(
        signer.verify::<SHA256, _>(content_type, CONTENT, &provider),
        Err(CMSError::SignatureAlgorithmMismatch)
    ));
}

/// A signer that writes `rsaEncryption` round-trips, and only an RSASSA-PKCS1-v1_5 signer
/// with its own digest can be one.
#[test]
fn a_signer_writes_rsa_encryption() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::generate(&mut rng).unwrap();
    let signer = RSAEncryptionSigner::new(DeterministicKeySigner::new(&sk).unwrap()).unwrap();
    assert_eq!(signer.max_signature_value_len(), 256);
    let written = round_trip(signer, &KeyVerifierProvider::new(&pk));
    assert_eq!(written.algorithm, x509_oid::RSA_ENCRYPTION);
    assert_eq!(written.parameters, Some(AlgorithmParameters::Null(Null)));

    let pss_sk = sk.components().key::<RSA2048_PSS_SHA256>();
    assert!(matches!(
        RSAEncryptionSigner::new(KeySigner::new(&pss_sk, &mut rng).unwrap()),
        Err(CMSError::SignatureAlgorithmMismatch)
    ));
    let other_digest = WithDigest::<SHA512, _>::new(DeterministicKeySigner::new(&sk).unwrap());
    assert!(matches!(
        RSAEncryptionSigner::new(other_digest),
        Err(CMSError::DigestAlgorithmMismatch)
    ));
}
