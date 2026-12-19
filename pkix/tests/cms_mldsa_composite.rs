//! Composite ML-DSA in CMS signed-data (RFC 10082), through the algorithms' variable-length
//! bindings: RFC 10082 Appendix B's example, verified with the key of RFC 10073 Appendix E
//! that it names; a signer and its verification for each of the 18 algorithms, whose digest is
//! RFC 10082 Table 1's and is the algorithm's pre-hash; and signed attributes in an order that
//! is not DER's, verified over their DER form.
//!
//! The example is bc-test-data's `pqc/crypto/composite/rfc10082_signed_data_example.pem` (the
//! appendix's PEM), and the keys `rfc10073_testvectors.json`. A test whose data is not found
//! fails.
#![cfg(feature = "mldsa_composite")]

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core::traits::{AlgorithmOID, HashOneShot, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Encode, Null, OctetString, encode_to_slice};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignerIdentifier, oid, sign_data_out};
use bouncycastle_pkix::operator::algorithms::CompositeMLDSAAlgorithm;
use bouncycastle_pkix::operator::{
    ContentSigner, ContentVerifierProvider, MAX_DIGEST_LEN, PKIXVariableLengthSignatureAlgorithm,
    VariableLengthKeySigner, VariableLengthKeyVerifierProvider, digest_identifier,
};
use bouncycastle_pkix::pkcs::algorithms::mldsa_composite_private_key_from;
use bouncycastle_pkix::x509::algorithms::mldsa_composite_public_key_from;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"a Composite ML-DSA signed-data";

fn vectors() -> Value {
    let vectors = bc_test_data_json("pqc/crypto/composite", "rfc10073_testvectors.json");
    let tests = vectors["tests"].as_array().expect("a tests array");
    assert_eq!(tests.len(), 21, "rfc10073_testvectors.json: expected 21 vectors");
    vectors
}

fn b64(vectors: &Value, tc_id: &str, field: &str) -> Vec<u8> {
    let tests = vectors["tests"].as_array().expect("a tests array");
    let case = tests.iter().find(|case| case["tcId"] == tc_id);
    let case = case.unwrap_or_else(|| panic!("no vector for {tc_id}"));
    let text = case[field].as_str().unwrap_or_else(|| panic!("no {field}"));
    bouncycastle_core::base64::decode(text).unwrap_or_else(|e| panic!("{field}: {e:?}"))
}

/// `A`'s RFC 10073 Appendix E key pair, read through the RFC's serializations.
fn keys<A, const PK_LEN: usize, const SK_LEN: usize>(
    vectors: &Value,
) -> (CompositeMLDSAPublicKey<A>, CompositeMLDSAPrivateKey<A>)
where
    A: CompositeMLDSAAlgorithm + CompositePublicKeyLen<PK_LEN> + CompositePrivateKeyLen<SK_LEN>,
{
    let tc_id = format!("id-{}", A::ALG_NAME);
    let pk = mldsa_composite_public_key_from::<A, PK_LEN>(&b64(vectors, &tc_id, "pk")).unwrap();
    let sk = mldsa_composite_private_key_from::<A, SK_LEN>(&b64(vectors, &tc_id, "sk")).unwrap();
    (pk, sk)
}

/// A message signed by `sk` with one signer, as `sign_data_out` writes it.
fn signed<A, const SIG_LEN: usize>(sk: &CompositeMLDSAPrivateKey<A>) -> Vec<u8>
where
    A: CompositeMLDSAAlgorithm + CompositeMaxSignatureLen<SIG_LEN>,
{
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
    let signer = VariableLengthKeySigner::<A, _, SIG_LEN>::new(sk, &mut DefaultRNG::default());
    // The message, its SignerInfo again and the longest signature value (`sign_data_out`).
    let mut out = vec![0u8; 3 * SIG_LEN + 2048];
    let len = sign_data_out(CONTENT, &sid, None, signer.unwrap(), &mut out).unwrap();
    out.truncate(len);
    out
}

/// A message over `content` with one signer that has no signed attributes.
fn without_signed_attributes(
    digest: &AlgorithmIdentifier<'_>,
    algorithm: &AlgorithmIdentifier<'_>,
    signature: &[u8],
    content: &[u8],
) -> Vec<u8> {
    use common::{oid as oid_tlv, seq, set, tlv};
    let der = |identifier: &AlgorithmIdentifier<'_>| {
        let mut out = [0u8; 32];
        encode_to_slice(identifier, &mut out).unwrap().to_vec()
    };
    let signer = seq(&[
        &tlv(0x02, &[3]),
        &tlv(0x80, &[0xAB; 20]),
        &der(digest),
        &der(algorithm),
        &tlv(0x04, signature),
    ]);
    let encap = seq(&[&oid_tlv(oid::ID_DATA.as_bytes()), &tlv(0xA0, &tlv(0x04, content))]);
    let signed = seq(&[&tlv(0x02, &[3]), &set(&[&der(digest)]), &encap, &set(&[&signer])]);
    seq(&[&oid_tlv(oid::ID_SIGNED_DATA.as_bytes()), &tlv(0xA0, &signed)])
}

type Example = MLDSA65_ECDSA_P256_SHA512;
const EXAMPLE_PK_LEN: usize = Example::PK_LEN;
const EXAMPLE_SK_LEN: usize = Example::SK_LEN;
const EXAMPLE_SIG_LEN: usize = Example::SIG_MAX_LEN;

/// RFC 10082 Appendix B: "a SignedData with a single id-MLDSA65-ECDSA-P256-SHA512 signer, with
/// signed attributes included", signed with "the example public keys and certificates specified
/// in Appendix E of [RFC10073], specifically ... tcId: id-MLDSA65-ECDSA-P256-SHA512".
#[test]
fn rfc_10082_appendix_b() {
    let pem = common::bc_test_data("pqc/crypto/composite/rfc10082_signed_data_example.pem");
    let der = common::pem_block(&pem, "CMS");
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    assert_eq!(info.content_type, oid::ID_SIGNED_DATA);
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.version, 1);

    // Section 3.2: digestAlgorithms includes Table 1's, id-sha512 with its parameters omitted.
    let sha512 = digest_identifier::<SHA512>().unwrap();
    let digests: Vec<_> = signed.digest_algorithms.iter().map(|a| a.unwrap()).collect();
    assert_eq!(digests, core::slice::from_ref(&sha512));
    assert_eq!(signed.encap_content_info.e_content_type, oid::ID_DATA);
    let content = signed.content().unwrap();
    assert_eq!(content, b"id-MLDSA65-ECDSA-P256-SHA512 signed-data example with signed attributes");
    // "the signing certificate is not included in the CMS encoding"
    assert!(signed.certificates.is_none() && signed.crls.is_none());

    // One signer, the subject of Appendix E's certificate, with Section 3.4's identifiers.
    let signers: Vec<_> = signed.signers().map(|s| s.unwrap()).collect();
    assert_eq!(signers.len(), 1);
    let signer = &signers[0];
    let vectors = vectors();
    let cert_der = b64(&vectors, "id-MLDSA65-ECDSA-P256-SHA512", "x5c");
    let certificate = Certificate::from_der(&cert_der).unwrap();
    let SignerIdentifier::IssuerAndSerialNumber(ias) = &signer.sid else { panic!("sid form") };
    assert_eq!(ias.issuer, certificate.tbs().issuer);
    assert_eq!(ias.serial_number, certificate.tbs().serial_number);
    assert_eq!(signer.digest_algorithm, sha512);
    let algorithm = AlgorithmIdentifier::new(x509_oid::ID_MLDSA65_ECDSA_P256_SHA512);
    assert_eq!(signer.signature_algorithm, algorithm);
    assert!(signer.unsigned_attrs.is_none());

    // content-type, signing-time and message-digest, in DER order: the example has no
    // algorithm protection attribute.
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert!(attributes.is_der_form());
    let types: Vec<_> = attributes.iter().map(|a| a.unwrap().attr_type).collect();
    assert_eq!(types, [oid::ID_CONTENT_TYPE, oid::ID_SIGNING_TIME, oid::ID_MESSAGE_DIGEST]);
    assert_eq!(attributes.message_digest().unwrap().as_bytes(), SHA512::hash(content));

    // It verifies with the certificate's key, and the signature is Composite-ML-DSA's over the
    // DER attributes with the empty context (Section 3.3).
    let pk = certificate.public_key::<CompositeMLDSAPublicKey<Example>>().unwrap();
    assert_eq!(pk, keys::<Example, EXAMPLE_PK_LEN, EXAMPLE_SK_LEN>(&vectors).0);
    let provider = VariableLengthKeyVerifierProvider::<Example, _, EXAMPLE_SIG_LEN>::new(&pk);
    signer.verify::<SHA512, _>(&oid::ID_DATA, content, &provider).unwrap();
    signed.verify_signer(signer, &provider).unwrap();
    let mut over = vec![0u8; attributes.contents().len() + 6];
    let len = attributes.der_for_signature(&mut over).unwrap();
    pk.verify(&over[..len], &[], signer.signature.as_bytes()).unwrap();
    assert!(pk.verify(&over[..len], b"ctx", signer.signature.as_bytes()).is_err());

    // Re-encodes to the input.
    let mut out = vec![0u8; der.len()];
    assert_eq!(info.encoded_len().unwrap(), der.len());
    assert_eq!(encode_to_slice(&info, &mut out).unwrap(), &der[..]);

    // Another content, content type or digest algorithm; another key of the algorithm.
    assert_eq!(
        signer.verify::<SHA512, _>(&oid::ID_DATA, b"another content", &provider),
        Err(CMSError::MessageDigestMismatch)
    );
    assert_eq!(
        signer.verify::<SHA512, _>(&oid::ID_SIGNED_DATA, content, &provider),
        Err(CMSError::ContentTypeMismatch)
    );
    assert_eq!(
        signer.verify::<SHA256, _>(&oid::ID_DATA, content, &provider),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    // The same traditional key beside another ML-DSA key.
    let mut other = <CompositeMLDSAPublicKey<Example> as PublicKey<EXAMPLE_PK_LEN>>::encode(&pk);
    other[0] ^= 1;
    let other = <CompositeMLDSAPublicKey<Example> as PublicKey<EXAMPLE_PK_LEN>>::from_bytes(&other);
    let other = other.unwrap();
    let other_provider =
        VariableLengthKeyVerifierProvider::<Example, _, EXAMPLE_SIG_LEN>::new(&other);
    assert!(matches!(
        signer.verify::<SHA512, _>(&oid::ID_DATA, content, &other_provider),
        Err(CMSError::Signature(_))
    ));

    // A bit of the signature, which ends the message, and an octet of the signing time.
    let mut bad = der.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    let mut time = der.clone();
    let at = der.windows(13).position(|w| w == b"260121203920Z").expect("the signing time");
    time[at] = b'3';
    for bad in [bad, time] {
        let bad_info = ContentInfo::from_ber(&bad, &mut []).unwrap();
        let bad_signed = bad_info.signed_data().unwrap();
        let bad_signer = bad_signed.signers().next().unwrap().unwrap();
        assert!(matches!(
            bad_signer.verify::<SHA512, _>(&oid::ID_DATA, content, &provider),
            Err(CMSError::Signature(_))
        ));
    }
}

/// What a signer of `A` writes and how it is verified: Section 3.4's identifiers, the
/// algorithm's own and Table 1's digest `D`, with their parameters absent; that digest is
/// `A`'s pre-hash PH; the signature is Composite-ML-DSA's over the DER attributes with the empty
/// context; and a verifier serves the algorithm's identifier with its parameters absent and no
/// other.
fn signer_and_verifier<A, D, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    vectors: &Value,
) where
    A: CompositeMLDSAAlgorithm
        + CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
    D: AlgorithmOID,
{
    let name = A::ALG_NAME;
    let (pk, sk) = keys::<A, PK_LEN, SK_LEN>(vectors);
    let algorithm = AlgorithmIdentifier::new(<A as CompositeMLDSAAlgorithm>::ALGORITHM);
    let digest_algorithm = digest_identifier::<D>().unwrap();
    assert_eq!(digest_identifier::<A::ContentDigest>().unwrap(), digest_algorithm, "{name}");
    let no_context = <A as PKIXVariableLengthSignatureAlgorithm<SIG_LEN>>::no_context();
    assert!(no_context.is_empty(), "{name}");

    let signer = VariableLengthKeySigner::<A, _, SIG_LEN>::new(&sk, &mut DefaultRNG::default());
    let signer = signer.unwrap();
    assert_eq!(signer.algorithm_identifier(), algorithm, "{name}");
    assert_eq!(signer.digest_algorithm_identifier().unwrap(), digest_algorithm, "{name}");
    assert_eq!(signer.max_signature_value_len(), A::SIG_MAX_LEN, "{name}");
    // RFC 10082 Section 3.4: the content digest is the pre-hash.
    let mut content_digest = [0u8; MAX_DIGEST_LEN];
    let len = signer.content_digest_out(CONTENT, &mut content_digest).unwrap();
    let mut ph = [0u8; 64];
    let ph_len = CompositeMLDSAPreHasher::<A>::hash_out(CONTENT, &mut ph).unwrap();
    assert_eq!(content_digest[..len], ph[..ph_len], "{name}");

    let message = signed::<A, SIG_LEN>(&sk);
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let digests: Vec<_> = signed.digest_algorithms.iter().map(|a| a.unwrap()).collect();
    assert_eq!(digests, core::slice::from_ref(&digest_algorithm), "{name}");
    let signer_info = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer_info.digest_algorithm, digest_algorithm, "{name}");
    assert_eq!(signer_info.signature_algorithm, algorithm, "{name}");
    let attributes = signer_info.signed_attrs.as_ref().unwrap();
    // RFC 10082 Section 5: the CMS algorithm protection attribute "SHOULD be included in
    // signed attributes". It names the two identifiers beside it, which verifying checks.
    let mut types: Vec<_> = attributes.iter().map(|a| a.unwrap().attr_type).collect();
    types.sort_by_key(|t| *t == oid::ID_AA_CMS_ALGORITHM_PROTECTION);
    assert_eq!(
        types,
        [oid::ID_CONTENT_TYPE, oid::ID_MESSAGE_DIGEST, oid::ID_AA_CMS_ALGORITHM_PROTECTION],
        "{name}"
    );
    let protection = attributes.get(&oid::ID_AA_CMS_ALGORITHM_PROTECTION).unwrap().unwrap();
    let der = |identifier: &AlgorithmIdentifier<'_>| {
        let mut out = [0u8; 32];
        let len = encode_to_slice(identifier, &mut out).unwrap().len();
        out[..len].to_vec()
    };
    // `signatureAlgorithm [1] IMPLICIT SignatureAlgorithmIdentifier` (RFC 6211 Section 2).
    let mut tagged = der(&algorithm);
    tagged[0] = 0xA1;
    let contents = [der(&digest_algorithm), tagged].concat();
    let expected = [&[0x30, contents.len() as u8][..], &contents].concat();
    assert_eq!(protection.single_value().unwrap().raw(), expected, "{name}");
    assert_eq!(attributes.message_digest().unwrap().as_bytes(), &ph[..ph_len], "{name}");
    let signature = signer_info.signature.as_bytes();
    assert!(signature.len() <= A::SIG_MAX_LEN, "{name}");
    let mut over = vec![0u8; attributes.contents().len() + 6];
    let over_len = attributes.der_for_signature(&mut over).unwrap();
    pk.verify(&over[..over_len], &[], signature).unwrap_or_else(|e| panic!("{name}: {e:?}"));

    let provider = VariableLengthKeyVerifierProvider::<A, _, SIG_LEN>::new(&pk);
    signed.verify_signer(&signer_info, &provider).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let verified = signer_info.verify::<A::ContentDigest, _>(&oid::ID_DATA, CONTENT, &provider);
    verified.unwrap_or_else(|e| panic!("{name}: {e:?}"));
    // RFC 10082 Section 5: "If the digestAlgorithm and pre-hash algorithm don't match, the
    // verifier SHOULD reject the message as invalid CMS". With signed attributes, here.
    let other = if digest_algorithm == digest_identifier::<SHA256>().unwrap() {
        signer_info.verify::<SHA512, _>(&oid::ID_DATA, CONTENT, &provider)
    } else {
        signer_info.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &provider)
    };
    assert_eq!(other, Err(CMSError::DigestAlgorithmMismatch), "{name}");
    // And without them, where the signature is over the content: a signer naming the
    // pre-hash verifies, and one naming another digest is refused.
    let signer = VariableLengthKeySigner::<A, _, SIG_LEN>::new(&sk, &mut DefaultRNG::default());
    let over_content = signer.unwrap().sign(CONTENT).unwrap();
    let another = if digest_algorithm == digest_identifier::<SHA256>().unwrap() {
        digest_identifier::<SHA512>().unwrap()
    } else {
        digest_identifier::<SHA256>().unwrap()
    };
    for (digest, expected) in
        [(&digest_algorithm, Ok(())), (&another, Err(CMSError::DigestAlgorithmMismatch))]
    {
        let message = without_signed_attributes(digest, &algorithm, &over_content, CONTENT);
        let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
        let signer_info = signed.signers().next().unwrap().unwrap();
        assert!(signer_info.signed_attrs.is_none(), "{name}");
        assert_eq!(signed.verify_signer(&signer_info, &provider), expected, "{name}");
    }
    let message = without_signed_attributes(&digest_algorithm, &algorithm, &over_content, b"other");
    let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    let signer_info = signed.signers().next().unwrap().unwrap();
    let refused = signed.verify_signer(&signer_info, &provider);
    assert!(matches!(refused, Err(CMSError::Signature(_))), "{name}: {refused:?}");
    // RFC 10082 Section 3.4: the parameters "MUST be absent", and the identifier is the
    // algorithm's own, not another composite's.
    let own = <A as CompositeMLDSAAlgorithm>::ALGORITHM;
    let other = if own == x509_oid::ID_MLDSA44_ED25519_SHA512 {
        x509_oid::ID_MLDSA65_ED25519_SHA512
    } else {
        x509_oid::ID_MLDSA44_ED25519_SHA512
    };
    let with_null =
        AlgorithmIdentifier { algorithm: own, parameters: Some(AlgorithmParameters::Null(Null)) };
    for wrong in [with_null, AlgorithmIdentifier::new(other)] {
        let refused = provider.verifier(&wrong, signature);
        assert!(matches!(refused, Err(PKIXError::AlgorithmMismatch)), "{name}");
    }
}

/// Every algorithm, with its RFC 10082 Table 1 digest: id-sha256 for the two RSA-2048 and the
/// ECDSA-P256-SHA256 composites of ML-DSA-44, id-shake256 for MLDSA87-Ed448-SHAKE256, and
/// id-sha512 for the other 14.
#[test]
fn every_algorithm_signs_and_verifies_signed_data() {
    let v = &vectors();
    macro_rules! check {
        ($a:ty, $d:ty) => {
            signer_and_verifier::<
                $a,
                $d,
                { <$a as CompositeMLDSA>::PK_LEN },
                { <$a as CompositeMLDSA>::SK_LEN },
                { <$a as CompositeMLDSA>::SIG_MAX_LEN },
            >(v)
        };
    }
    check!(MLDSA44_RSA2048_PSS_SHA256, SHA256);
    check!(MLDSA44_RSA2048_PKCS15_SHA256, SHA256);
    check!(MLDSA44_Ed25519_SHA512, SHA512);
    check!(MLDSA44_ECDSA_P256_SHA256, SHA256);
    check!(MLDSA65_RSA3072_PSS_SHA512, SHA512);
    check!(MLDSA65_RSA3072_PKCS15_SHA512, SHA512);
    check!(MLDSA65_RSA4096_PSS_SHA512, SHA512);
    check!(MLDSA65_RSA4096_PKCS15_SHA512, SHA512);
    check!(MLDSA65_ECDSA_P256_SHA512, SHA512);
    check!(MLDSA65_ECDSA_P384_SHA512, SHA512);
    check!(MLDSA65_ECDSA_brainpoolP256r1_SHA512, SHA512);
    check!(MLDSA65_Ed25519_SHA512, SHA512);
    check!(MLDSA87_ECDSA_P384_SHA512, SHA512);
    check!(MLDSA87_ECDSA_brainpoolP384r1_SHA512, SHA512);
    check!(MLDSA87_Ed448_SHAKE256, SHAKE256);
    check!(MLDSA87_RSA3072_PSS_SHA512, SHA512);
    check!(MLDSA87_RSA4096_PSS_SHA512, SHA512);
    check!(MLDSA87_ECDSA_P521_SHA512, SHA512);
}

/// Signed attributes in an order that is not DER's, message-digest before content-type, with
/// the signature over their sorted DER form: a verifier checks the DER form (RFC 5652 Section
/// 5.4), so the signer verifies.
#[test]
fn attributes_out_of_der_order_verify_over_their_der_form() {
    let (pk, sk) = keys::<Example, EXAMPLE_PK_LEN, EXAMPLE_SK_LEN>(&vectors());
    let der = signed::<Example, EXAMPLE_SIG_LEN>(&sk);
    let provider = VariableLengthKeyVerifierProvider::<Example, _, EXAMPLE_SIG_LEN>::new(&pk);

    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    let signed_data = info.signed_data().unwrap();
    let signer = signed_data.signers().next().unwrap().unwrap();
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert!(attributes.is_der_form());
    let contents = attributes.contents();
    let (_, _, after_first) = common::split(contents);
    let (first, second) = contents.split_at(contents.len() - after_first.len());
    let at = der.windows(contents.len()).position(|w| w == contents).unwrap();
    let mut swapped = der.clone();
    swapped[at..at + contents.len()].copy_from_slice(&[second, first].concat());

    let info = ContentInfo::from_ber(&swapped, &mut []).unwrap();
    let signed_data = info.signed_data().unwrap();
    let signer = signed_data.signers().next().unwrap().unwrap();
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert!(!attributes.is_der_form());
    let types: Vec<_> = attributes.iter().map(|a| a.unwrap().attr_type).collect();
    assert_eq!(
        types,
        [oid::ID_AA_CMS_ALGORITHM_PROTECTION, oid::ID_MESSAGE_DIGEST, oid::ID_CONTENT_TYPE]
    );
    signer.verify::<SHA512, _>(&oid::ID_DATA, CONTENT, &provider).unwrap();
    signed_data.verify_signer(&signer, &provider).unwrap();
}
