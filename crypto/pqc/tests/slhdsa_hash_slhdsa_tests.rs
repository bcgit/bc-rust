//! HashSLH-DSA (FIPS 205, Algorithms 23 and 25) through the framework's streaming, one-shot and
//! pre-hash suites, on the `as_prehash::<H>()` views of `f`-set keys under their registered hashes,
//! and what is particular to it: 𝑀′, the strength rule, the names and OIDs.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicPreHashSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, PreHashSigningKey, PreHashVerifyingKey, SigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{Algorithm, AlgorithmOID, HashOneShot};
use bouncycastle_core_test_framework::signature::TestFrameworkSignature;
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle_pqc::slhdsa::hazmat::{AnyStrength, InternalSigningKey};
use bouncycastle_pqc::slhdsa::*;
use bouncycastle_rng::DefaultRNG;

/// The HashSLH-DSA views of one key pair under the hash `H`, for the framework, whose runners take
/// a function returning the keys by value: a view borrows its key, so the pair lives in a static.
/// A macro, one function per parameter set, because a static cannot be generic.
macro_rules! views {
    ($name:ident, $alg:ty, $P:ty, $PK:ty, $SK:ty) => {
        fn $name<H: bouncycastle_core::signature_key::PreHash>() -> Result<
            (HashSLHDSAPublicKey<'static, $P, H>, HashSLHDSAPrivateKey<'static, $P, H>),
            SignatureError,
        > {
            static PAIR: std::sync::OnceLock<($PK, $SK)> = std::sync::OnceLock::new();
            let (pk, sk) = PAIR.get_or_init(|| <$alg>::keygen(&mut DefaultRNG::default()).unwrap());
            Ok((pk.as_prehash(), sk.as_prehash()))
        }
    };
}
views!(
    views_sha2_128f,
    SLHDSA_SHA2_128f,
    SLHDSA_SHA2_128fParams,
    SLHDSA_SHA2_128fPublicKey,
    SLHDSA_SHA2_128fPrivateKey
);
views!(
    views_sha2_192f,
    SLHDSA_SHA2_192f,
    SLHDSA_SHA2_192fParams,
    SLHDSA_SHA2_192fPublicKey,
    SLHDSA_SHA2_192fPrivateKey
);
views!(
    views_shake_128f,
    SLHDSA_SHAKE_128f,
    SLHDSA_SHAKE_128fParams,
    SLHDSA_SHAKE_128fPublicKey,
    SLHDSA_SHAKE_128fPrivateKey
);
views!(
    views_shake_256f,
    SLHDSA_SHAKE_256f,
    SLHDSA_SHAKE_256fParams,
    SLHDSA_SHAKE_256fPublicKey,
    SLHDSA_SHAKE_256fPrivateKey
);

#[test]
fn core_framework_roles_over_the_message() {
    let tf = TestFrameworkSignature::new();
    tf.test_signature::<_, _, _, SLHDSA_SHA2_128f_SIG_LEN>(views_sha2_128f::<SHA256>, false);
    tf.test_signature::<_, _, _, SLHDSA_SHAKE_256f_SIG_LEN>(views_shake_256f::<SHAKE256>, false);
    tf.test_deterministic_signature::<_, _, _, SLHDSA_SHA2_192f_SIG_LEN>(
        views_sha2_192f::<SHA512>,
        false,
    );
    tf.test_deterministic_signature::<_, _, _, SLHDSA_SHAKE_128f_SIG_LEN>(
        views_shake_128f::<SHAKE128>,
        false,
    );
}

#[test]
fn core_framework_roles_over_a_digest() {
    let tf = TestFrameworkSignature::new();
    tf.test_ph_signature::<_, _, _, SLHDSA_SHAKE_128f_SIG_LEN>(views_shake_128f::<SHAKE128>, false);
    tf.test_ph_signature::<_, _, _, SLHDSA_SHA2_192f_SIG_LEN>(views_sha2_192f::<SHA512>, false);
    tf.test_deterministic_ph_signature::<_, _, _, SLHDSA_SHA2_128f_SIG_LEN>(
        views_sha2_128f::<SHA256>,
        false,
    );
    tf.test_deterministic_ph_signature::<_, _, _, SLHDSA_SHAKE_256f_SIG_LEN>(
        views_shake_256f::<SHAKE256>,
        false,
    );
}

fn keypair() -> (SLHDSA_SHA2_128fPublicKey, SLHDSA_SHA2_128fPrivateKey) {
    SLHDSA_SHA2_128f::keygen(&mut FixedSeedRNG::new((0u8..48).collect::<Vec<u8>>())).unwrap()
}

/// Algorithm 23, line 24: 𝑀′ = toByte(1, 1) ∥ toByte(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ OID ∥ PH_𝑀, the OID being
/// line 10's DER encoding of SHA-256's, 0x0609608648016503040201.
#[test]
fn test_hash_signature_is_internal_signature_of_m_prime() {
    let (_pk, sk) = keypair();
    let msg = b"message";
    let ctx = b"ctx";
    let sig = sk.as_prehash::<SHA256>().sign_deterministic(msg, ctx).unwrap();

    let mut m_prime = vec![1u8, ctx.len() as u8];
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(&[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
    m_prime.extend_from_slice(&SHA256::hash(msg));
    let mut internal = [0u8; SLHDSA_SHA2_128f_SIG_LEN];
    sk.sign_internal_deterministic_out(&m_prime, &mut internal).unwrap();
    assert_eq!(sig, internal);
    // Over the digest, the same signature.
    let ph = SHA256::hash(msg);
    assert_eq!(sk.as_prehash::<SHA256>().sign_ph_deterministic(&ph, ctx).unwrap(), internal);
}

/// The domain separator and the OID keep the pure signature, and the signature under another
/// hash, from verifying.
#[test]
fn test_no_cross_verification() {
    let (pk, sk) = keypair();
    let msg = b"message";
    let pure = sk.sign_deterministic(msg, &[]).unwrap();
    let hashed = sk.as_prehash::<SHA256>().sign_deterministic(msg, &[]).unwrap();
    pk.verify(msg, &[], &pure).unwrap();
    pk.as_prehash::<SHA256>().verify(msg, &[], &hashed).unwrap();
    assert!(pk.verify(msg, &[], &hashed).is_err());
    assert!(pk.as_prehash::<SHA256>().verify(msg, &[], &pure).is_err());
    assert!(pk.as_prehash::<SHA512>().verify(msg, &[], &hashed).is_err());
}

/// Section 10.2.2: SHA-256 and SHAKE128 are only for category 1. A category 3 key refuses them,
/// unless named through `AnyStrength`, which leaves the signature at the hash's strength.
#[test]
fn test_strength_rule() {
    let (pk, sk) = views_sha2_192f::<SHA256>().unwrap();
    let mut rng = DefaultRNG::default();
    let too_weak = |r: Result<(), SignatureError>| {
        assert!(matches!(r, Err(SignatureError::PreHashTooWeak)), "{r:?}");
    };
    too_weak(sk.create_signer(&[], &mut rng).map(|_| ()));
    too_weak(sk.sign(b"m", &[], &mut rng).map(|_| ()));
    too_weak(sk.sign_deterministic(b"m", &[]).map(|_| ()));
    too_weak(sk.sign_ph(&[0u8; 32], &[], &mut rng).map(|_| ()));
    too_weak(sk.sign_ph_deterministic(&[0u8; 32], &[]).map(|_| ()));
    too_weak(pk.create_verifier(&[]).map(|_| ()));
    too_weak(pk.verify(b"m", &[], &[0u8; SLHDSA_SHA2_192f_SIG_LEN]));
    too_weak(pk.verify_ph(&[0u8; 32], &[], &[0u8; SLHDSA_SHA2_192f_SIG_LEN]));

    let (pk, sk) = views_sha2_192f::<AnyStrength<SHA256>>().unwrap();
    let sig = sk.sign_deterministic(b"m", &[]).unwrap();
    pk.verify(b"m", &[], &sig).unwrap();
    assert_eq!(
        HashSLHDSA::<SLHDSA_SHA2_192fParams, AnyStrength<SHA256>>::MAX_SECURITY_STRENGTH,
        bouncycastle_core::security_strength::SecurityStrength::_128bit
    );
}

#[test]
fn test_pre_hash_length_is_checked() {
    let (pk, sk) = keypair();
    let sk = sk.as_prehash::<SHA256>();
    let pk = pk.as_prehash::<SHA256>();
    for len in [0, 31, 33, 64] {
        let ph = vec![0u8; len];
        assert!(matches!(sk.sign_ph_deterministic(&ph, &[]), Err(SignatureError::LengthError(_))));
        assert!(matches!(
            pk.verify_ph(&ph, &[], &[0u8; SLHDSA_SHA2_128f_SIG_LEN]),
            Err(SignatureError::LengthError(_))
        ));
    }
}

#[test]
fn test_names_and_oids() {
    assert_eq!(HashSLHDSA_SHA2_128s_with_SHA256::ALG_NAME, "HashSLH-DSA-SHA2-128s_with_SHA256");
    assert_eq!(
        HashSLHDSA_SHAKE_256f_with_SHAKE256::ALG_NAME,
        "HashSLH-DSA-SHAKE-256f_with_SHAKE256"
    );
    let oids: [&[u32]; 12] = [
        HashSLHDSA_SHA2_128s_with_SHA256::OID,
        HashSLHDSA_SHA2_128f_with_SHA256::OID,
        HashSLHDSA_SHA2_192s_with_SHA512::OID,
        HashSLHDSA_SHA2_192f_with_SHA512::OID,
        HashSLHDSA_SHA2_256s_with_SHA512::OID,
        HashSLHDSA_SHA2_256f_with_SHA512::OID,
        HashSLHDSA_SHAKE_128s_with_SHAKE128::OID,
        HashSLHDSA_SHAKE_128f_with_SHAKE128::OID,
        HashSLHDSA_SHAKE_192s_with_SHAKE256::OID,
        HashSLHDSA_SHAKE_192f_with_SHAKE256::OID,
        HashSLHDSA_SHAKE_256s_with_SHAKE256::OID,
        HashSLHDSA_SHAKE_256f_with_SHAKE256::OID,
    ];
    let ders: [&[u8]; 12] = [
        HashSLHDSA_SHA2_128s_with_SHA256::OID_DER,
        HashSLHDSA_SHA2_128f_with_SHA256::OID_DER,
        HashSLHDSA_SHA2_192s_with_SHA512::OID_DER,
        HashSLHDSA_SHA2_192f_with_SHA512::OID_DER,
        HashSLHDSA_SHA2_256s_with_SHA512::OID_DER,
        HashSLHDSA_SHA2_256f_with_SHA512::OID_DER,
        HashSLHDSA_SHAKE_128s_with_SHAKE128::OID_DER,
        HashSLHDSA_SHAKE_128f_with_SHAKE128::OID_DER,
        HashSLHDSA_SHAKE_192s_with_SHAKE256::OID_DER,
        HashSLHDSA_SHAKE_192f_with_SHAKE256::OID_DER,
        HashSLHDSA_SHAKE_256s_with_SHAKE256::OID_DER,
        HashSLHDSA_SHAKE_256f_with_SHAKE256::OID_DER,
    ];
    // id-hash-slh-dsa-sha2-128s-with-sha256 { sigAlgs 35 } through
    // id-hash-slh-dsa-shake-256f-with-shake256 { sigAlgs 46 }, in this order.
    for (i, (oid, der)) in oids.iter().zip(ders).enumerate() {
        let last = 35 + i as u32;
        assert_eq!(*oid, &[2, 16, 840, 1, 101, 3, 4, 3, last]);
        assert_eq!(der, &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last as u8]);
    }
}
