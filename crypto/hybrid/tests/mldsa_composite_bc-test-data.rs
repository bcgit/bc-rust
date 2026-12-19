//! RFC 10073 Appendix E's test vectors for the 18 Composite ML-DSA algorithms, from
//! bc-test-data's `pqc/crypto/composite/rfc10073_testvectors.json`: the RFC's [TestVectors]
//! file at commit f0627ab of github.com/lamps-wg/draft-composite-sigs, whose content is
//! Appendix E's JSON with the RFC's line wrapping undone.
//!
//! For each algorithm, the three tests Appendix E asks for: "Load the public key pk or
//! certificate x5c and use it to verify the signature s over the message m", "Validate the
//! self-signed certificate x5c" (its signature, under the vector's key), and "Load the signing
//! private key sk or sk_pkcs8 and use it to produce a new signature that can be verified using
//! the provided pk or x5c", plus `sWithContext` under `ctx`. The keys are read from the RFC's
//! serializations into the keys' own encodings; `bouncycastle-pkix`'s suite reads the
//! serializations, the certificates and `sk_pkcs8` themselves. The three pure ML-DSA cases
//! ("provided for each underlying ML-DSA algorithm in isolation for the purposes of
//! debugging") are not composites and are skipped.
//!
//! Each vector's key pair is also held to the behaviour of `mldsa_composite_common`, which is
//! where the RSA-3072 and RSA-4096 composites, whose keys take long to generate in a debug
//! build, meet it.
//!
//! A test whose data is not found fails.

mod mldsa_composite_common;

use bouncycastle_core::base64;
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::OneShotVerifyingKey;
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json};
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_pqc::mldsa::MLDSA_SEED_LEN;
use bouncycastle_rng::HashDRBG_SHA512;
use mldsa_composite_common::{
    exercise, other_keys, rfc_private_key_to_raw, rfc_public_key_to_raw, sign, tlv,
};

const TEST_DATA_DIR: &str = "pqc/crypto/composite";
const TEST_DATA_FILE: &str = "rfc10073_testvectors.json";

fn b64(case: &Value, field: &str) -> Vec<u8> {
    base64::decode(case[field].as_str().unwrap_or_else(|| panic!("no {field}"))).unwrap()
}

/// The TBSCertificate's whole encoding and the signature of the X.509 certificate `der` (RFC
/// 5280 Section 4.1): `SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`.
fn certificate_parts(der: &[u8]) -> (&[u8], &[u8]) {
    let (_, cert, _) = tlv(der);
    let (_, _, rest) = tlv(cert);
    let tbs = &cert[..cert.len() - rest.len()];
    let (_, _, rest) = tlv(rest);
    let (tag, bits, _) = tlv(rest);
    assert!(tag == 0x03 && bits[0] == 0, "a BIT STRING of whole octets");
    (tbs, &bits[1..])
}

fn check<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    case: &Value,
    m: &[u8],
    ctx: &[u8],
) where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
{
    let name = A::ALG_NAME;
    let s = b64(case, "s");
    let s_with_context = b64(case, "sWithContext");

    // Test 1: the public key verifies `s` over `m` with the empty context, and `sWithContext`
    // under `ctx`, and neither under the other's context.
    let pk =
        CompositeMLDSAPublicKey::<A>::from_bytes(&rfc_public_key_to_raw::<A>(&b64(case, "pk")))
            .unwrap_or_else(|e| panic!("{name}: pk: {e:?}"));
    assert!(s.len() <= A::SIG_MAX_LEN && s_with_context.len() <= A::SIG_MAX_LEN, "{name}");
    pk.verify(m, b"", &s).unwrap_or_else(|e| panic!("{name}: s: {e:?}"));
    pk.verify(m, ctx, &s_with_context).unwrap_or_else(|e| panic!("{name}: sWithContext: {e:?}"));
    assert_eq!(pk.verify(m, ctx, &s), Err(SignatureError::SignatureVerificationFailed), "{name}");
    assert_eq!(
        pk.verify(m, b"", &s_with_context),
        Err(SignatureError::SignatureVerificationFailed),
        "{name}"
    );
    assert_eq!(
        pk.verify(b"another message", b"", &s),
        Err(SignatureError::SignatureVerificationFailed),
        "{name}"
    );

    // Test 2: the certificate's self-signature verifies under that key with the empty context.
    let x5c = b64(case, "x5c");
    let (tbs, signature) = certificate_parts(&x5c);
    pk.verify(tbs, b"", signature).unwrap_or_else(|e| panic!("{name}: x5c: {e:?}"));

    // Test 3: the private key is the vector's public key's, and makes new signatures that key
    // verifies, with and without a context.
    let sk =
        CompositeMLDSAPrivateKey::<A>::from_bytes(&rfc_private_key_to_raw::<A>(&b64(case, "sk")))
            .unwrap_or_else(|e| panic!("{name}: sk: {e:?}"));
    assert_eq!(sk.pub_key().unwrap(), pk, "{name}: sk's public key");
    let mut rng = HashDRBG_SHA512::new_from_os();
    for context in [b"".as_slice(), ctx] {
        let sig = sign::<A, SIG_LEN>(&sk, m, context, &mut rng).unwrap();
        assert!(sig.len() <= A::SIG_MAX_LEN, "{name}");
        pk.verify(m, context, &sig).unwrap_or_else(|e| panic!("{name}: fresh signature: {e:?}"));
    }

    exercise::<A, PK_LEN, SK_LEN, SIG_LEN>(&pk, &sk);
}

/// [`check`] at the algorithm's key and signature lengths.
macro_rules! at {
    ($a:ty) => {
        check::<
            $a,
            { <$a as CompositeMLDSA>::PK_LEN },
            { <$a as CompositeMLDSA>::SK_LEN },
            { <$a as CompositeMLDSA>::SIG_MAX_LEN },
        >
    };
}

#[test]
fn rfc10073_appendix_e() {
    let vectors = bc_test_data_json(TEST_DATA_DIR, TEST_DATA_FILE);
    let m = b64(&vectors, "m");
    let ctx = b64(&vectors, "ctx");
    assert_eq!(m, b"The quick brown fox jumps over the lazy dog.");
    assert_eq!(ctx, b"The lethargic, colorless dog sat beneath the energetic, stationary fox.");

    let mut composites = 0;
    for case in vectors["tests"].as_array().unwrap() {
        let run: fn(&Value, &[u8], &[u8]) = match case["tcId"].as_str().unwrap() {
            "id-ML-DSA-44" | "id-ML-DSA-65" | "id-ML-DSA-87" => continue,
            "id-MLDSA44-RSA2048-PSS-SHA256" => at!(MLDSA44_RSA2048_PSS_SHA256),
            "id-MLDSA44-RSA2048-PKCS15-SHA256" => at!(MLDSA44_RSA2048_PKCS15_SHA256),
            "id-MLDSA44-Ed25519-SHA512" => at!(MLDSA44_Ed25519_SHA512),
            "id-MLDSA44-ECDSA-P256-SHA256" => at!(MLDSA44_ECDSA_P256_SHA256),
            "id-MLDSA65-RSA3072-PSS-SHA512" => at!(MLDSA65_RSA3072_PSS_SHA512),
            "id-MLDSA65-RSA3072-PKCS15-SHA512" => at!(MLDSA65_RSA3072_PKCS15_SHA512),
            "id-MLDSA65-RSA4096-PSS-SHA512" => at!(MLDSA65_RSA4096_PSS_SHA512),
            "id-MLDSA65-RSA4096-PKCS15-SHA512" => at!(MLDSA65_RSA4096_PKCS15_SHA512),
            "id-MLDSA65-ECDSA-P256-SHA512" => at!(MLDSA65_ECDSA_P256_SHA512),
            "id-MLDSA65-ECDSA-P384-SHA512" => at!(MLDSA65_ECDSA_P384_SHA512),
            "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512" => at!(MLDSA65_ECDSA_brainpoolP256r1_SHA512),
            "id-MLDSA65-Ed25519-SHA512" => at!(MLDSA65_Ed25519_SHA512),
            "id-MLDSA87-ECDSA-P384-SHA512" => at!(MLDSA87_ECDSA_P384_SHA512),
            "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512" => at!(MLDSA87_ECDSA_brainpoolP384r1_SHA512),
            "id-MLDSA87-Ed448-SHAKE256" => at!(MLDSA87_Ed448_SHAKE256),
            "id-MLDSA87-RSA3072-PSS-SHA512" => at!(MLDSA87_RSA3072_PSS_SHA512),
            "id-MLDSA87-RSA4096-PSS-SHA512" => at!(MLDSA87_RSA4096_PSS_SHA512),
            "id-MLDSA87-ECDSA-P521-SHA512" => at!(MLDSA87_ECDSA_P521_SHA512),
            other => panic!("unknown tcId {other}"),
        };
        run(case, &m, &ctx);
        composites += 1;
    }
    assert_eq!(composites, 18, "every Composite ML-DSA algorithm has a vector");
}

/// The vector of the algorithm `B`'s private key, in the keys' own encoding.
fn raw_sk<B: CompositeMLDSA>(vectors: &Value) -> Vec<u8> {
    let tc_id = format!("id-{}", B::ALG_NAME);
    let tests = vectors["tests"].as_array().unwrap();
    let case = tests.iter().find(|case| case["tcId"] == tc_id.as_str()).unwrap();
    rfc_private_key_to_raw::<B>(&b64(case, "sk"))
}

/// `A`'s vector key pair against another key of `A`: the ML-DSA seed of the private key of
/// `S`'s vector followed by the traditional key of `T`'s. A raw key encoding names no
/// algorithm, so the keys of algorithms with `A`'s components of `A`'s sizes are keys of `A`.
fn other_key<A, S, T, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    vectors: &Value,
) where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
    S: CompositeMLDSA,
    T: CompositeMLDSA,
{
    let sk = CompositeMLDSAPrivateKey::<A>::from_bytes(&raw_sk::<A>(vectors)).unwrap();
    let mut other = raw_sk::<S>(vectors)[..MLDSA_SEED_LEN].to_vec();
    other.extend_from_slice(&raw_sk::<T>(vectors)[MLDSA_SEED_LEN..]);
    let other = CompositeMLDSAPrivateKey::<A>::from_bytes(&other).unwrap();
    other_keys::<A, PK_LEN, SIG_LEN>(&sk.pub_key().unwrap(), &sk, &other.pub_key().unwrap());
}

/// The six composites with RSA-3072 or RSA-4096, whose keys take long to generate in a debug
/// build, against keys made of the other vectors' components; the other twelve meet
/// `other_keys` in `mldsa_composite_tests.rs`, over generated keys.
#[test]
fn rsa3072_and_rsa4096_other_keys() {
    let v = &bc_test_data_json(TEST_DATA_DIR, TEST_DATA_FILE);
    macro_rules! against {
        ($a:ty, $seed:ty, $trad:ty) => {
            other_key::<
                $a,
                $seed,
                $trad,
                { <$a as CompositeMLDSA>::PK_LEN },
                { <$a as CompositeMLDSA>::SK_LEN },
                { <$a as CompositeMLDSA>::SIG_MAX_LEN },
            >(v)
        };
    }
    use MLDSA65_RSA3072_PKCS15_SHA512 as A65_3072_PKCS15;
    use MLDSA65_RSA3072_PSS_SHA512 as A65_3072_PSS;
    use MLDSA65_RSA4096_PKCS15_SHA512 as A65_4096_PKCS15;
    use MLDSA65_RSA4096_PSS_SHA512 as A65_4096_PSS;
    use MLDSA87_RSA3072_PSS_SHA512 as A87_3072_PSS;
    use MLDSA87_RSA4096_PSS_SHA512 as A87_4096_PSS;
    against!(A65_3072_PSS, A65_3072_PKCS15, A65_3072_PKCS15);
    against!(A65_3072_PKCS15, A65_3072_PSS, A65_3072_PSS);
    against!(A65_4096_PSS, A65_4096_PKCS15, A65_4096_PKCS15);
    against!(A65_4096_PKCS15, A65_4096_PSS, A65_4096_PSS);
    against!(A87_3072_PSS, A87_4096_PSS, A65_3072_PSS);
    against!(A87_4096_PSS, A87_3072_PSS, A65_4096_PSS);
}
