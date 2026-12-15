//! Pure SLH-DSA (FIPS 205, Algorithms 22 and 24) through the framework's one-shot suites, and
//! what is particular to it: 𝑀′'s domain separator and context, and the key-pair check.
//!
//! SLH-DSA signing cannot stream, so its keys implement the one-shot roles alone, and the public
//! key adds a verifier made from the signature. The suites run over the
//! six fast `f` sets, since the role code is generic over the set; every set's signing and
//! verifying is pinned by the vectors in `slhdsa_slhdsa_bc-test-data.rs`. Wycheproof has no
//! SLH-DSA vectors at the commit the workflows pin, so there is no Wycheproof suite.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey,
    SignatureFirstVerifyingKey,
};
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, KeyPairGenerator, SignatureFirstVerifier,
};
use bouncycastle_core_test_framework::signature::TestFrameworkSignature;
use bouncycastle_pqc::slhdsa::hazmat::{InternalSigningKey, InternalVerifyingKey};
use bouncycastle_pqc::slhdsa::*;
use bouncycastle_rng::DefaultRNG;

/// The hedged and the deterministic one-shot suites, one test per set so that they run in parallel.
mod core_framework_one_shots {
    use super::*;
    macro_rules! tests {
        ($($t:ident: $A:ty, $SIG_LEN:ident;)*) => {$(
            #[test]
            fn $t() {
                let tf = TestFrameworkSignature::new();
                let keygen = || <$A>::keygen(&mut DefaultRNG::default());
                tf.test_one_shot_signature::<$A, _, _, $SIG_LEN>(keygen, false);
                tf.test_deterministic_one_shot_signature::<$A, _, _, $SIG_LEN>(keygen, false);
                let (pk, sk) = keygen().unwrap();
                tf.test_signature_first_verifier::<$A, _, $SIG_LEN>(&pk, |msg, ctx| {
                    sk.sign_deterministic(msg, ctx).unwrap()
                });
            }
        )*};
    }
    tests! {
        sha2_128f: SLHDSA_SHA2_128f, SLHDSA_SHA2_128f_SIG_LEN;
        sha2_192f: SLHDSA_SHA2_192f, SLHDSA_SHA2_192f_SIG_LEN;
        sha2_256f: SLHDSA_SHA2_256f, SLHDSA_SHA2_256f_SIG_LEN;
        shake_128f: SLHDSA_SHAKE_128f, SLHDSA_SHAKE_128f_SIG_LEN;
        shake_192f: SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192f_SIG_LEN;
        shake_256f: SLHDSA_SHAKE_256f, SLHDSA_SHAKE_256f_SIG_LEN;
    }
}

fn keypair() -> (SLHDSA_SHA2_128fPublicKey, SLHDSA_SHA2_128fPrivateKey) {
    SLHDSA_SHA2_128f::keygen(&mut FixedSeedRNG::new((0u8..48).collect::<Vec<u8>>())).unwrap()
}

/// Algorithm 22, line 8: 𝑀′ = toByte(0, 1) ∥ toByte(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ 𝑀. The deterministic pure
/// signature is the internal signature of that 𝑀′, and the internal verify accepts it as such.
#[test]
fn test_pure_signature_is_internal_signature_of_m_prime() {
    let (pk, sk) = keypair();
    let msg = b"message";
    let ctx = b"ctx";
    let sig = sk.sign_deterministic(msg, ctx).unwrap();

    let mut m_prime = vec![0u8, ctx.len() as u8];
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(msg);
    let mut internal = [0u8; SLHDSA_SHA2_128f_SIG_LEN];
    sk.sign_internal_deterministic_out(&m_prime, &mut internal).unwrap();
    assert_eq!(sig, internal);
    pk.verify_internal(&m_prime, &sig).unwrap();

    // The empty context is two zero bytes before the message.
    let mut m_prime = vec![0u8, 0u8];
    m_prime.extend_from_slice(msg);
    sk.sign_internal_deterministic_out(&m_prime, &mut internal).unwrap();
    assert_eq!(sk.sign_deterministic(msg, &[]).unwrap(), internal);
}

/// A 255-byte context is accepted, the bound of Algorithms 22 and 24.
#[test]
fn test_ctx_of_255_bytes() {
    let (pk, sk) = keypair();
    let ctx = [0x5Au8; 255];
    let sig = sk.sign_deterministic(b"m", &ctx).unwrap();
    pk.verify(b"m", &ctx, &sig).unwrap();
    assert!(matches!(pk.verify(b"m", &[0x5Au8; 256], &sig), Err(SignatureError::LengthError(_))));
}

/// The hedged signature draws 𝑛 bytes for 𝑎𝑑𝑑𝑟𝑛𝑑, so it differs from the deterministic one.
#[test]
fn test_hedged_draws_addrnd() {
    let (pk, sk) = keypair();
    let mut rng = FixedSeedRNG::new((100u8..132).collect::<Vec<u8>>());
    let hedged = sk.sign(b"m", &[], &mut rng).unwrap();
    pk.verify(b"m", &[], &hedged).unwrap();
    assert_ne!(hedged, sk.sign_deterministic(b"m", &[]).unwrap());
}

#[test]
fn test_signature_length_is_checked() {
    let (pk, sk) = keypair();
    let sig = sk.sign_deterministic(b"m", &[]).unwrap();
    for len in [0, SLHDSA_SHA2_128f_SIG_LEN - 1, SLHDSA_SHA2_128f_SIG_LEN + 1] {
        let mut bad = sig.to_vec();
        bad.resize(len, 0);
        assert!(matches!(pk.verify(b"m", &[], &bad), Err(SignatureError::LengthError(_))));
    }
}

/// The verifier made from the signature agrees with the one-shot, however the message is cut, on
/// each hash instantiation: SHAKE, SHA2 for category 1 and SHA2 for categories 3 and 5.
mod verifier_for {
    use super::*;
    macro_rules! tests {
        ($($t:ident: $A:ty;)*) => {$(
            #[test]
            fn $t() {
                let (pk, sk) = <$A>::keygen(&mut DefaultRNG::default()).unwrap();
                let msg: Vec<u8> = (0u8..=200).collect();
                let sig = sk.sign_deterministic(&msg, b"ctx").unwrap();
                pk.verify(&msg, b"ctx", &sig).unwrap();
                for cut in [0, 1, 64, 128, 200, 201] {
                    let mut verifier = pk.create_verifier_for(&sig, b"ctx").unwrap();
                    verifier.do_update(&msg[..cut]);
                    verifier.do_update(&msg[cut..]);
                    verifier.do_verify_final().unwrap();
                }
                let failed = Err(SignatureError::SignatureVerificationFailed);
                // Another message, a message cut short, another context, another signature.
                let mut verifier = pk.create_verifier_for(&sig, b"ctx").unwrap();
                verifier.do_update(&msg[1..]);
                assert_eq!(verifier.do_verify_final(), failed);
                let mut verifier = pk.create_verifier_for(&sig, b"ctx").unwrap();
                verifier.do_update(&msg[..200]);
                assert_eq!(verifier.do_verify_final(), failed);
                let mut verifier = pk.create_verifier_for(&sig, b"cty").unwrap();
                verifier.do_update(&msg);
                assert_eq!(verifier.do_verify_final(), failed);
                for at in [0, sig.len() / 2, sig.len() - 1] {
                    let mut bad = sig;
                    bad[at] ^= 1;
                    let mut verifier = pk.create_verifier_for(&bad, b"ctx").unwrap();
                    verifier.do_update(&msg);
                    assert_eq!(verifier.do_verify_final(), failed);
                }
            }
        )*};
    }
    tests! {
        sha2_128f: SLHDSA_SHA2_128f;
        sha2_192f: SLHDSA_SHA2_192f;
        shake_128f: SLHDSA_SHAKE_128f;
    }
}

/// The verifier is refused what the one-shot refuses: a context over 255 bytes and a signature
/// of another length.
#[test]
fn test_verifier_for_checks_context_and_length() {
    let (pk, sk) = keypair();
    let sig = sk.sign_deterministic(b"m", &[0x5Au8; 255]).unwrap();
    let mut verifier = pk.create_verifier_for(&sig, &[0x5Au8; 255]).unwrap();
    verifier.do_update(b"m");
    verifier.do_verify_final().unwrap();
    let long = pk.create_verifier_for(&sig, &[0x5Au8; 256]);
    assert!(matches!(long, Err(SignatureError::LengthError(_))));
    for len in [0, SLHDSA_SHA2_128f_SIG_LEN - 1, SLHDSA_SHA2_128f_SIG_LEN + 1] {
        let mut bad = sig.to_vec();
        bad.resize(len, 0);
        let refused = pk.create_verifier_for(&bad, &[]);
        assert!(matches!(refused, Err(SignatureError::LengthError(_))));
    }
}

#[test]
fn test_keypair_consistency_check() {
    let (pk, sk) = keypair();
    SLHDSA_SHA2_128f::keypair_consistency_check(&pk, &sk).unwrap();

    // Another key pair's public key.
    let (other_pk, other_sk) =
        SLHDSA_SHA2_128f::keygen(&mut FixedSeedRNG::new((1u8..49).collect::<Vec<u8>>())).unwrap();
    assert!(matches!(
        SLHDSA_SHA2_128f::keypair_consistency_check(&other_pk, &sk),
        Err(SignatureError::ConsistencyCheckFailed)
    ));
    // A private key whose stored PK.root is not the one its seeds give, with the matching pk.
    let mut bytes = bouncycastle_core::traits::PrivateKey::encode(&sk);
    bytes[63] ^= 1;
    let bad_sk =
        <SLHDSA_SHA2_128fPrivateKey as bouncycastle_core::traits::PrivateKey<64>>::from_bytes(
            &bytes,
        )
        .unwrap();
    let bad_pk = bad_sk.pub_key().unwrap();
    assert!(matches!(
        SLHDSA_SHA2_128f::keypair_consistency_check(&bad_pk, &bad_sk),
        Err(SignatureError::ConsistencyCheckFailed)
    ));
    // A private key whose SK.seed is not the one PK.root was made from.
    let mut bytes = bouncycastle_core::traits::PrivateKey::encode(&other_sk);
    bytes[0] ^= 1;
    let bad_sk =
        <SLHDSA_SHA2_128fPrivateKey as bouncycastle_core::traits::PrivateKey<64>>::from_bytes(
            &bytes,
        )
        .unwrap();
    assert!(SLHDSA_SHA2_128f::keypair_consistency_check(&other_pk, &bad_sk).is_err());
}

#[test]
fn test_keygen_out_matches_keygen() {
    let seed: Vec<u8> = (0u8..48).collect();
    let (pk, sk) = SLHDSA_SHA2_128f::keygen(&mut FixedSeedRNG::new(seed.clone())).unwrap();
    let (mut pk2, mut sk2) = keypair_other();
    SLHDSA_SHA2_128f::keygen_out(&mut FixedSeedRNG::new(seed.clone()), &mut pk2, &mut sk2).unwrap();
    assert!(pk2 == pk && sk2 == sk);

    let mut pk3 = SLHDSA_SHA2_128fPublicKey::zeroized();
    let mut sk3 = SLHDSA_SHA2_128fPrivateKey::zeroized();
    SLHDSA_SHA2_128f::keygen_out(&mut FixedSeedRNG::new(seed), &mut pk3, &mut sk3).unwrap();
    assert!(pk3 == pk && sk3 == sk);
}

/// The zeroized keys are all zero. That they sign and verify nothing is in
/// `slhdsa_slhdsa_zeroized_tests.rs`.
#[test]
fn test_zeroized_keys() {
    use bouncycastle_core::traits::{PrivateKey, PublicKey};
    assert_eq!(PublicKey::encode(&SLHDSA_SHA2_128fPublicKey::zeroized()), [0u8; 32]);
    assert_eq!(PrivateKey::encode(&SLHDSA_SHA2_128fPrivateKey::zeroized()), [0u8; 64]);
}

fn keypair_other() -> (SLHDSA_SHA2_128fPublicKey, SLHDSA_SHA2_128fPrivateKey) {
    SLHDSA_SHA2_128f::keygen(&mut FixedSeedRNG::new((7u8..55).collect::<Vec<u8>>())).unwrap()
}

#[test]
fn test_algorithm_metadata() {
    assert_eq!(SLHDSA_SHA2_128s::ALG_NAME, "SLH-DSA-SHA2-128s");
    assert_eq!(SLHDSA_SHAKE_256f::ALG_NAME, "SLH-DSA-SHAKE-256f");
    assert_eq!(SLHDSA_SHA2_128s::OID, &[2, 16, 840, 1, 101, 3, 4, 3, 20]);
    assert_eq!(SLHDSA_SHAKE_256f::OID, &[2, 16, 840, 1, 101, 3, 4, 3, 31]);
    assert_eq!(
        SLHDSA_SHA2_192f::OID_DER,
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 23]
    );
    assert_eq!(
        SLHDSA_SHAKE_192s::MAX_SECURITY_STRENGTH,
        bouncycastle_core::security_strength::SecurityStrength::_192bit
    );
}

/// `keygen_out` clears both keys first and leaves them cleared on every error: a refused RNG and a
/// short draw, from keys that held a key pair.
#[test]
fn test_keygen_out_clears_on_error() {
    use bouncycastle_core::traits::{PrivateKey, PublicKey};
    use bouncycastle_core_test_framework::ShortRNG;

    let mut weak = FixedSeedRNG::new((0u8..48).collect::<Vec<u8>>());
    weak.set_security_strength(bouncycastle_core::security_strength::SecurityStrength::_112bit);
    let rngs: [&mut dyn bouncycastle_core::traits::RNG; 2] = [&mut weak, &mut ShortRNG];
    for rng in rngs {
        let (mut pk, mut sk) = keypair();
        assert!(SLHDSA_SHA2_128f::keygen_out(rng, &mut pk, &mut sk).is_err());
        assert_eq!(PublicKey::encode(&pk), [0u8; 32]);
        assert_eq!(PrivateKey::encode(&sk), [0u8; 64]);
    }
}

/// A short draw of 𝑎𝑑𝑑𝑟𝑛𝑑 is refused, and nothing is left in the output.
#[test]
fn test_hedged_sign_refuses_a_short_draw() {
    use bouncycastle_core_test_framework::ShortRNG;
    let (_pk, sk) = keypair();
    let mut out = [0xAAu8; SLHDSA_SHA2_128f_SIG_LEN];
    assert!(matches!(
        sk.sign_out(b"m", &[], &mut ShortRNG, &mut out),
        Err(SignatureError::RNGError(_))
    ));
    assert!(out.iter().all(|&b| b == 0));
}
