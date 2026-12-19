//! The `core` roles of the 18 Composite ML-DSA algorithms through
//! `bouncycastle-core-test-framework`'s suites: for every algorithm the variable-length signing
//! roles against the verifying ones, the key encodings and key pair generation, and for the 11
//! whose signatures have one length (RSA and EdDSA) the fixed-length signing roles too.
//!
//! An RSA-3072 or RSA-4096 key takes long to generate in a debug build, so the signing and key
//! suites of the six composites with one run over RFC 10073 Appendix E's key pair (bc-test-data's
//! `pqc/crypto/composite/rfc10073_testvectors.json`; a test whose data is not found fails), and
//! their key generation is tested apart, with one generated key pair of each through its
//! encodings, a signature and its verification: RSA-3072's by default and RSA-4096's
//! `#[ignore]`d, as `bouncycastle_modexp`'s RSA-4096 key generation is.

mod mldsa_composite_common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, VariableLengthOneShotSigningKey};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::key_pair::TestFrameworkKeyPairGenerator;
use bouncycastle_core_test_framework::signature::{
    TestFrameworkSignature, TestFrameworkSignatureKeys,
};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data_json;
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_rng::HashDRBG_SHA512;
use mldsa_composite_common::{
    INVALID, MSG, is_ecdsa, rfc_private_key_to_raw, rfc_public_key_to_raw,
};

type KeyPair<A> = Result<(CompositeMLDSAPublicKey<A>, CompositeMLDSAPrivateKey<A>), SignatureError>;

/// A fresh key pair.
fn generated<A: CompositeMLDSA>() -> KeyPair<A> {
    CompositeMLDSAPrivateKey::<A>::generate(&mut HashDRBG_SHA512::new_from_os())
}

/// RFC 10073 Appendix E's key pair of `A`, read into the keys' own encodings.
fn appendix_e<A, const PK_LEN: usize, const SK_LEN: usize>() -> KeyPair<A>
where
    A: CompositePublicKeyLen<PK_LEN> + CompositePrivateKeyLen<SK_LEN>,
{
    let vectors = bc_test_data_json("pqc/crypto/composite", "rfc10073_testvectors.json");
    let tests = vectors["tests"].as_array().expect("a tests array");
    assert_eq!(tests.len(), 21, "rfc10073_testvectors.json: expected 21 vectors");
    let tc_id = format!("id-{}", A::ALG_NAME);
    let case = tests.iter().find(|case| case["tcId"] == tc_id.as_str());
    let case = case.unwrap_or_else(|| panic!("no vector for {tc_id}"));
    let b64 = |field: &str| {
        let text = case[field].as_str().unwrap_or_else(|| panic!("no {field}"));
        bouncycastle_core::base64::decode(text).unwrap_or_else(|e| panic!("{field}: {e:?}"))
    };
    let pk = CompositeMLDSAPublicKey::<A>::from_bytes(&rfc_public_key_to_raw::<A>(&b64("pk")))?;
    let sk = CompositeMLDSAPrivateKey::<A>::from_bytes(&rfc_private_key_to_raw::<A>(&b64("sk")))?;
    Ok((pk, sk))
}

/// Every algorithm's roles: the variable-length signing roles against the verifying ones, the
/// signatures varying in length only where the traditional component is ECDSA, and the keys'.
fn every_algorithm<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(
    keygen: fn() -> KeyPair<A>,
) where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
{
    TestFrameworkSignature::new()
        .test_variable_length_signature::<A, _, _, SIG_LEN>(keygen, is_ecdsa::<A>());
    TestFrameworkSignatureKeys::new().test_keys::<_, _, PK_LEN, SK_LEN>(keygen);
}

/// The fixed-length signing roles of an RSA or EdDSA pairing.
fn one_length<A: CompositeSignatureLen<SIG_LEN>, const SIG_LEN: usize>(keygen: fn() -> KeyPair<A>) {
    TestFrameworkSignature::new().test_signature::<A, _, _, SIG_LEN>(keygen, false);
}

fn key_pairs<A: CompositeMLDSA>() {
    TestFrameworkKeyPairGenerator::new()
        .test::<CompositeMLDSAPrivateKey<A>>(&mut HashDRBG_SHA512::new_from_os());
}

/// One generated key pair through its encodings, signing with the decoded private key and
/// verifying with the decoded public key: what the suites above check of the RSA-3072 and
/// RSA-4096 composites over RFC 10073's key pair instead.
fn generated_key_signs<A, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>()
where
    A: CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
        + CompositeMaxSignatureLen<SIG_LEN>,
{
    let name = A::ALG_NAME;
    let (pk, sk) = generated::<A>().unwrap();
    let decoded_pk = CompositeMLDSAPublicKey::<A>::from_bytes(&pk.encode()).unwrap();
    let decoded_sk = CompositeMLDSAPrivateKey::<A>::from_bytes(&sk.encode()).unwrap();
    assert!(decoded_pk == pk && decoded_sk == sk, "{name}");
    assert_eq!(decoded_sk.pub_key().unwrap(), pk, "{name}");
    let mut sig = [0u8; SIG_LEN];
    let mut rng = HashDRBG_SHA512::new_from_os();
    let len = decoded_sk.sign_variable_length_out(MSG, b"", &mut rng, &mut sig).unwrap();
    assert_eq!(len, SIG_LEN, "{name}");
    decoded_pk.verify(MSG, b"", &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert_eq!(decoded_pk.verify(b"another message", b"", &sig), INVALID, "{name}");
}

/// [`generated_key_signs`] at the algorithm's lengths.
macro_rules! generated_key_signs {
    ($a:ty) => {
        generated_key_signs::<
            $a,
            { <$a as CompositeMLDSA>::PK_LEN },
            { <$a as CompositeMLDSA>::SK_LEN },
            { <$a as CompositeMLDSA>::SIG_MAX_LEN },
        >()
    };
}

#[test]
fn mldsa44_rsa2048_pss_sha256() {
    type A = MLDSA44_RSA2048_PSS_SHA256;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    one_length::<A, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa44_rsa2048_pkcs15_sha256() {
    type A = MLDSA44_RSA2048_PKCS15_SHA256;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    one_length::<A, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa44_ed25519_sha512() {
    type A = MLDSA44_Ed25519_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    one_length::<A, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa44_ecdsa_p256_sha256() {
    type A = MLDSA44_ECDSA_P256_SHA256;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa65_rsa3072_pss_sha512() {
    type A = MLDSA65_RSA3072_PSS_SHA512;
    let keygen = appendix_e::<A, { A::PK_LEN }, { A::SK_LEN }>;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(keygen);
    one_length::<A, { A::SIG_MAX_LEN }>(keygen);
}

#[test]
fn mldsa65_rsa3072_pkcs15_sha512() {
    type A = MLDSA65_RSA3072_PKCS15_SHA512;
    let keygen = appendix_e::<A, { A::PK_LEN }, { A::SK_LEN }>;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(keygen);
    one_length::<A, { A::SIG_MAX_LEN }>(keygen);
}

#[test]
fn mldsa65_rsa4096_pss_sha512() {
    type A = MLDSA65_RSA4096_PSS_SHA512;
    let keygen = appendix_e::<A, { A::PK_LEN }, { A::SK_LEN }>;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(keygen);
    one_length::<A, { A::SIG_MAX_LEN }>(keygen);
}

#[test]
fn mldsa65_rsa4096_pkcs15_sha512() {
    type A = MLDSA65_RSA4096_PKCS15_SHA512;
    let keygen = appendix_e::<A, { A::PK_LEN }, { A::SK_LEN }>;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(keygen);
    one_length::<A, { A::SIG_MAX_LEN }>(keygen);
}

#[test]
fn mldsa65_ecdsa_p256_sha512() {
    type A = MLDSA65_ECDSA_P256_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa65_ecdsa_p384_sha512() {
    type A = MLDSA65_ECDSA_P384_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa65_ecdsa_brainpoolp256r1_sha512() {
    type A = MLDSA65_ECDSA_brainpoolP256r1_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa65_ed25519_sha512() {
    type A = MLDSA65_Ed25519_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    one_length::<A, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa87_ecdsa_p384_sha512() {
    type A = MLDSA87_ECDSA_P384_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa87_ecdsa_brainpoolp384r1_sha512() {
    type A = MLDSA87_ECDSA_brainpoolP384r1_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa87_ed448_shake256() {
    type A = MLDSA87_Ed448_SHAKE256;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    one_length::<A, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn mldsa87_rsa3072_pss_sha512() {
    type A = MLDSA87_RSA3072_PSS_SHA512;
    let keygen = appendix_e::<A, { A::PK_LEN }, { A::SK_LEN }>;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(keygen);
    one_length::<A, { A::SIG_MAX_LEN }>(keygen);
}

#[test]
fn mldsa87_rsa4096_pss_sha512() {
    type A = MLDSA87_RSA4096_PSS_SHA512;
    let keygen = appendix_e::<A, { A::PK_LEN }, { A::SK_LEN }>;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(keygen);
    one_length::<A, { A::SIG_MAX_LEN }>(keygen);
}

#[test]
fn mldsa87_ecdsa_p521_sha512() {
    type A = MLDSA87_ECDSA_P521_SHA512;
    every_algorithm::<A, { A::PK_LEN }, { A::SK_LEN }, { A::SIG_MAX_LEN }>(generated::<A>);
    key_pairs::<A>();
}

#[test]
fn rsa3072_key_pairs() {
    key_pairs::<MLDSA65_RSA3072_PSS_SHA512>();
    key_pairs::<MLDSA65_RSA3072_PKCS15_SHA512>();
    key_pairs::<MLDSA87_RSA3072_PSS_SHA512>();
    generated_key_signs!(MLDSA65_RSA3072_PSS_SHA512);
    generated_key_signs!(MLDSA65_RSA3072_PKCS15_SHA512);
    generated_key_signs!(MLDSA87_RSA3072_PSS_SHA512);
}

#[test]
#[ignore = "tens of minutes in a debug build: run with --release --ignored"]
fn rsa4096_key_pairs() {
    key_pairs::<MLDSA65_RSA4096_PSS_SHA512>();
    key_pairs::<MLDSA65_RSA4096_PKCS15_SHA512>();
    key_pairs::<MLDSA87_RSA4096_PSS_SHA512>();
    generated_key_signs!(MLDSA65_RSA4096_PSS_SHA512);
    generated_key_signs!(MLDSA65_RSA4096_PKCS15_SHA512);
    generated_key_signs!(MLDSA87_RSA4096_PSS_SHA512);
}
