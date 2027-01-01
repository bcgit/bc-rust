//! Composite ML-DSA in X.509 (RFC 10073 Section 5), through the algorithms' variable-length
//! bindings: each of Appendix E's self-signed certificates verifies with the key of its own
//! subjectPublicKeyInfo ("Validate the self-signed certificate x5c"), and fails to once a bit
//! of the signature or of the signed part is changed; and a certificate signed with each
//! algorithm's Appendix E private key carries the raw signature over its TBSCertificate, which
//! the vector's public key verifies.
//!
//! The vectors are bc-test-data's `pqc/crypto/composite/rfc10073_testvectors.json`. A test
//! whose data is not found fails.
#![cfg(feature = "mldsa_composite")]

use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json};
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::operator::algorithms::CompositeMLDSAAlgorithm;
use bouncycastle_pkix::operator::{VariableLengthKeySigner, VariableLengthKeyVerifierProvider};
use bouncycastle_pkix::pkcs::algorithms::mldsa_composite_private_key_from;
use bouncycastle_pkix::x509::algorithms::{SubjectPublicKey, mldsa_composite_public_key_from};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate, CertificateBuilder, NameBuilder, SubjectPublicKeyInfo, Time,
    Validity,
};
use bouncycastle_rng::DefaultRNG;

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

fn certificates<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(vectors: &Value)
where
    A: CompositeMLDSAAlgorithm<PublicKeyBytes = [u8; PK_LEN]>
        + CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
{
    let name = A::ALG_NAME;
    let tc_id = format!("id-{name}");
    let pk_bytes = b64(vectors, &tc_id, "pk");
    let pk = mldsa_composite_public_key_from::<A, PK_LEN>(&pk_bytes).unwrap();
    let provider = VariableLengthKeyVerifierProvider::<A, _, SIG_LEN>::new(&pk);
    // Section 5.3: "PARAMS ARE absent".
    let algorithm = AlgorithmIdentifier::new(<A as CompositeMLDSAAlgorithm>::ALGORITHM);

    let der = b64(vectors, &tc_id, "x5c");
    let cert = Certificate::from_der(&der).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert_eq!(cert.signature_algorithm, algorithm, "{name}");
    assert_eq!(cert.tbs().signature, algorithm, "{name}");
    assert_eq!(cert.public_key::<CompositeMLDSAPublicKey<A>>().unwrap(), pk, "{name}");
    cert.verify_signature(&provider).unwrap_or_else(|e| panic!("{name}: {e:?}"));

    // One bit of the signature, then one of the public key the certificate signs.
    let mut bad_signature = der.clone();
    *bad_signature.last_mut().unwrap() ^= 0x01;
    let cert = Certificate::from_der(&bad_signature).unwrap();
    let refused = cert.verify_signature(&provider);
    assert!(matches!(refused, Err(PKIXError::Signature(_))), "{name}: {refused:?}");
    let mut bad_tbs = der.clone();
    let at = der.windows(32).position(|w| w == &pk_bytes[..32]).expect("the public key");
    bad_tbs[at] ^= 0x01;
    let cert = Certificate::from_der(&bad_tbs).unwrap();
    let refused = cert.verify_signature(&provider);
    assert!(matches!(refused, Err(PKIXError::Signature(_))), "{name}: {refused:?}");

    // Section 5.1: the signatureValue BIT STRING holds the raw signature, here over the
    // TBSCertificate with the empty context.
    let sk = mldsa_composite_private_key_from::<A, SK_LEN>(&b64(vectors, &tc_id, "sk")).unwrap();
    let mut spki_scratch = vec![0u8; CompositeMLDSAPublicKey::<A>::SPKI_SCRATCH_LEN];
    let mut name_scratch = [0u8; 128];
    let subject = NameBuilder::new(&mut name_scratch).with_common_name(name).finish().unwrap();
    let validity =
        Validity::new(Time::from_date(2026, 1, 1).unwrap(), Time::from_date(2036, 1, 1).unwrap());
    let builder = CertificateBuilder::self_signed(
        1u64,
        subject,
        validity,
        SubjectPublicKeyInfo::from_key(&pk, &mut spki_scratch).unwrap(),
    );
    let signer = VariableLengthKeySigner::<A, _, SIG_LEN>::new(&sk, &mut DefaultRNG::default());
    let mut out = vec![0u8; CompositeMLDSAPublicKey::<A>::SPKI_SCRATCH_LEN + 2 * SIG_LEN + 1024];
    let len = builder.sign_out(signer.unwrap(), &mut out).unwrap();
    let cert = Certificate::from_der(&out[..len]).unwrap();
    assert_eq!(cert.signature_algorithm, algorithm, "{name}");
    assert_eq!(cert.signature_value.unused_bits(), 0, "{name}");
    let signature = cert.signature_value.data();
    assert!(signature.len() <= A::SIG_MAX_LEN, "{name}");
    pk.verify(cert.tbs_raw(), &[], signature).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    cert.verify_signature(&provider).unwrap_or_else(|e| panic!("{name}: {e:?}"));
}

#[test]
fn every_algorithm_verifies_its_certificate_and_signs_one() {
    let v = &vectors();
    macro_rules! check {
        ($a:ty) => {
            certificates::<
                $a,
                { <$a as CompositeMLDSA>::PK_LEN },
                { <$a as CompositeMLDSA>::SK_LEN },
                { <$a as CompositeMLDSA>::SIG_MAX_LEN },
            >(v)
        };
    }
    check!(MLDSA44_RSA2048_PSS_SHA256);
    check!(MLDSA44_RSA2048_PKCS15_SHA256);
    check!(MLDSA44_Ed25519_SHA512);
    check!(MLDSA44_ECDSA_P256_SHA256);
    check!(MLDSA65_RSA3072_PSS_SHA512);
    check!(MLDSA65_RSA3072_PKCS15_SHA512);
    check!(MLDSA65_RSA4096_PSS_SHA512);
    check!(MLDSA65_RSA4096_PKCS15_SHA512);
    check!(MLDSA65_ECDSA_P256_SHA512);
    check!(MLDSA65_ECDSA_P384_SHA512);
    check!(MLDSA65_ECDSA_brainpoolP256r1_SHA512);
    check!(MLDSA65_Ed25519_SHA512);
    check!(MLDSA87_ECDSA_P384_SHA512);
    check!(MLDSA87_ECDSA_brainpoolP384r1_SHA512);
    check!(MLDSA87_Ed448_SHAKE256);
    check!(MLDSA87_RSA3072_PSS_SHA512);
    check!(MLDSA87_RSA4096_PSS_SHA512);
    check!(MLDSA87_ECDSA_P521_SHA512);
}
