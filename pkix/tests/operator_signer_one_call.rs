//! A `ContentSigner` signs a whole message in one call, as its update and final do.
#![cfg(all(feature = "alloc", feature = "eddsa"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::ed25519::Ed25519PrivateKey;
use bouncycastle_pkix::operator::eddsa::OneShotKeyVerifierProvider;
use bouncycastle_pkix::operator::{
    ContentSigner, ContentVerifier, ContentVerifierProvider, KeySigner, KeyVerifierProvider,
    OneShotKeySigner,
};
use bouncycastle_rng::DefaultRNG;

const MESSAGE: &[u8] = b"to be signed";

fn verified<P: ContentVerifierProvider>(provider: &P, signer: &impl ContentSigner, value: &[u8]) {
    let mut verifier = provider.verifier(&signer.algorithm_identifier(), value).unwrap();
    verifier.do_update(MESSAGE);
    verifier.do_verify_final().unwrap();
}

#[test]
fn a_randomized_signer_signs_in_one_call() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    let reference = KeySigner::new(&sk, &mut rng).unwrap();

    let value = KeySigner::new(&sk, &mut rng).unwrap().sign(MESSAGE).unwrap();
    verified(&provider, &reference, &value);
    assert!(value.len() <= reference.max_signature_value_len());

    let mut out = [0xA5u8; 80];
    let len = KeySigner::new(&sk, &mut rng).unwrap().sign_out(MESSAGE, &mut out).unwrap();
    verified(&provider, &reference, &out[..len]);
    assert!(out[len..].iter().all(|b| *b == 0), "what the value does not fill is zero");
    // A buffer too short for the value is the final call's refusal, and is left zero.
    let mut short = [0xA5u8; 8];
    let refused = KeySigner::new(&sk, &mut rng).unwrap().sign_out(MESSAGE, &mut short);
    assert!(refused.is_err());
    assert_eq!(short, [0u8; 8]);
}

#[test]
fn a_one_shot_signer_gives_the_value_its_steps_give() {
    let (pk, sk) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; 32];
    let mut by_steps = OneShotKeySigner::new(&sk, &mut scratch);
    by_steps.do_update(&MESSAGE[..5]);
    by_steps.do_update(&MESSAGE[5..]);
    let mut expected = [0u8; 64];
    assert_eq!(by_steps.do_final_out(&mut expected).unwrap(), 64);

    let mut scratch = [0u8; 32];
    let value = OneShotKeySigner::new(&sk, &mut scratch).sign(MESSAGE).unwrap();
    assert_eq!(value, expected);
    let mut scratch = [0u8; 32];
    let mut out = [0xA5u8; 70];
    let len = OneShotKeySigner::new(&sk, &mut scratch).sign_out(MESSAGE, &mut out).unwrap();
    assert_eq!(out[..len], expected);

    let mut scratch = [0u8; 32];
    let reference = OneShotKeySigner::new(&sk, &mut scratch);
    verified(&OneShotKeyVerifierProvider::new(&pk), &reference, &value);
    // A message the signer's scratch cannot hold is refused as its steps refuse it.
    let mut small = [0u8; 4];
    assert!(OneShotKeySigner::new(&sk, &mut small).sign(MESSAGE).is_err());
    let (mut small, mut out) = ([0u8; 4], [0xA5u8; 64]);
    assert!(OneShotKeySigner::new(&sk, &mut small).sign_out(MESSAGE, &mut out).is_err());
    assert_eq!(out, [0u8; 64]);
}
