//! The refusal of a key that was never filled: every SLH-DSA and HashSLH-DSA role, the key-pair
//! check and the hazmat methods return `ActingOnZeroizedKey` for the all-zero keys
//! `zeroized()` makes and `keygen_out` leaves on an error, and for a decoded key whose PK.root is
//! all zero. The role code is generic over the set, so one set is enough.

use bouncycastle_core::errors::{KeyMaterialError, SignatureError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicPreHashSigningKey, DeterministicSigningKey,
    OneShotSigningKey, OneShotVerifyingKey, PreHashSigningKey, PreHashVerifyingKey,
    SignatureFirstVerifyingKey, SigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pqc::slhdsa::hazmat::{InternalSigningKey, InternalVerifyingKey};
use bouncycastle_pqc::slhdsa::*;

type PK = SLHDSA_SHA2_128fPublicKey;
type SK = SLHDSA_SHA2_128fPrivateKey;
const SIG_LEN: usize = SLHDSA_SHA2_128f_SIG_LEN;

fn refused<T>(result: Result<T, SignatureError>) -> bool {
    matches!(result, Err(SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey)))
}

fn rng() -> FixedSeedRNG<Vec<u8>> {
    FixedSeedRNG::new((0u8..48).collect())
}

fn keypair() -> (PK, SK) {
    SLHDSA_SHA2_128f::keygen(&mut rng()).unwrap()
}

/// Every signing entry point refuses `sk`, and clears the output of those that take one.
fn check_sk_refused(sk: &SK) {
    let mut out = [0xAAu8; SIG_LEN];
    let cleared = |out: &[u8; SIG_LEN]| out.iter().all(|&b| b == 0);

    assert!(refused(sk.sign_out(b"m", &[], &mut rng(), &mut out)));
    assert!(cleared(&out));
    out.fill(0xAA);
    assert!(refused(sk.sign_deterministic_out(b"m", &[], &mut out)));
    assert!(cleared(&out));

    let ph = sk.as_prehash::<SHA256>();
    assert!(refused(ph.create_signer(&[], &mut rng())));
    assert!(refused(ph.create_signer_deterministic(&[])));
    out.fill(0xAA);
    assert!(refused(ph.sign_out(b"m", &[], &mut rng(), &mut out)));
    assert!(cleared(&out));
    out.fill(0xAA);
    assert!(refused(ph.sign_deterministic_out(b"m", &[], &mut out)));
    assert!(cleared(&out));
    out.fill(0xAA);
    assert!(refused(ph.sign_ph_out(&[0u8; 32], &[], &mut rng(), &mut out)));
    assert!(cleared(&out));
    out.fill(0xAA);
    assert!(refused(ph.sign_ph_deterministic_out(&[0u8; 32], &[], &mut out)));
    assert!(cleared(&out));

    out.fill(0xAA);
    assert!(refused(sk.sign_internal_out(b"m", &[0u8; 16], &mut out)));
    assert!(cleared(&out));
    out.fill(0xAA);
    assert!(refused(sk.sign_internal_deterministic_out(b"m", &mut out)));
    assert!(cleared(&out));
}

/// Every verifying entry point refuses `pk`, with a signature that verifies under the real key, so
/// that the refusal is the guard's and not the verification's.
fn check_pk_refused(pk: &PK) {
    let (_, sk) = keypair();
    let sig = sk.sign_deterministic(b"m", &[]).unwrap();
    let mut internal = [0u8; SIG_LEN];
    sk.sign_internal_deterministic_out(b"m", &mut internal).unwrap();
    let mut ph_sig = [0u8; SIG_LEN];
    sk.as_prehash::<SHA256>().sign_ph_deterministic_out(&[0u8; 32], &[], &mut ph_sig).unwrap();

    assert!(refused(pk.verify(b"m", &[], &sig)));
    assert!(refused(pk.create_verifier_for(&sig, &[])));
    let ph = pk.as_prehash::<SHA256>();
    assert!(refused(ph.create_verifier(&[])));
    assert!(refused(ph.verify(b"m", &[], &sig)));
    assert!(refused(ph.verify_ph(&[0u8; 32], &[], &ph_sig)));
    assert!(refused(pk.verify_internal(b"m", &internal)));
}

#[test]
fn zeroized_keys_are_refused() {
    check_sk_refused(&SK::zeroized());
    check_pk_refused(&PK::zeroized());
}

/// The test is on PK.root: a decoded key whose PK.root alone is zero is refused, and one whose
/// PK.root alone is not is accepted, as far as the guard goes.
#[test]
fn the_test_is_on_pk_root() {
    let (pk, sk) = keypair();

    let mut sk_bytes = sk.encode();
    sk_bytes[48..].fill(0);
    check_sk_refused(&SK::from_bytes(&sk_bytes).unwrap());
    let mut pk_bytes = pk.encode();
    pk_bytes[16..].fill(0);
    check_pk_refused(&PK::from_bytes(&pk_bytes).unwrap());

    let mut only_root = [0u8; 64];
    only_root[48..].copy_from_slice(&sk.encode()[48..]);
    let only_root = SK::from_bytes(&only_root).unwrap();
    assert!(only_root.sign_deterministic(b"m", &[]).is_ok());
    let only_root =
        PK::from_bytes(&[[0u8; 16], pk.encode()[16..].try_into().unwrap()].concat()).unwrap();
    let sig = sk.sign_deterministic(b"m", &[]).unwrap();
    assert!(matches!(
        only_root.verify(b"m", &[], &sig),
        Err(SignatureError::SignatureVerificationFailed)
    ));
}

/// The key-pair check refuses either key unfilled, before it compares them.
#[test]
fn keypair_check_refuses_an_unfilled_key() {
    let (pk, sk) = keypair();
    assert!(refused(SLHDSA_SHA2_128f::keypair_consistency_check(&PK::zeroized(), &sk)));
    assert!(refused(SLHDSA_SHA2_128f::keypair_consistency_check(&pk, &SK::zeroized())));
    SLHDSA_SHA2_128f::keypair_consistency_check(&pk, &sk).unwrap();
}

/// What `keygen_out` leaves on an error is refused.
#[test]
fn failed_keygen_out_leaves_refused_keys() {
    let (mut pk, mut sk) = keypair();
    let mut weak = rng();
    weak.set_security_strength(bouncycastle_core::security_strength::SecurityStrength::_112bit);
    assert!(SLHDSA_SHA2_128f::keygen_out(&mut weak, &mut pk, &mut sk).is_err());
    check_sk_refused(&sk);
    check_pk_refused(&pk);
}
