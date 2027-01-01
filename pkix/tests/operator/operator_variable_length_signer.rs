//! `VariableLengthKeySigner` writes a signature of whatever length the key gave it as the
//! value, and `VariableLengthKeyVerifierProvider` verifies it, over a key made up for the
//! purpose: its signature is the message's length as a
//! byte, that many times over, so the lengths are known.
#![cfg(feature = "alloc")]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    OneShotVerifyingKey, SignatureAlgorithm, VariableLengthOneShotSigningKey,
    VariableLengthSigningKey, VerifyingKey, sign_variable_length_out_with_signer,
    verify_with_verifier,
};
use bouncycastle_core::traits::{
    Algorithm, FinishToken, HashOneShot, RNG, RNGExt, SignatureVerifier,
    VariableLengthSignatureSigner,
};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{ErrorKind, OID};
use bouncycastle_pkix::operator::{
    ContentSigner, ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN, OnePassVerifier,
    OnePassVerifierProvider, PKIXVariableLengthSignatureAlgorithm, VariableLengthKeySigner,
    VariableLengthKeyVerifierProvider,
};
use bouncycastle_pkix::x509::AlgorithmIdentifier;
use bouncycastle_pkix::x509::oid;

const MAX_LEN: usize = 12;

struct Toy;

impl Algorithm for Toy {
    const ALG_NAME: &'static str = "Toy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
}

impl SignatureAlgorithm for Toy {
    type Context<'c> = &'c [u8];
}

impl PKIXVariableLengthSignatureAlgorithm<MAX_LEN> for Toy {
    type Digest = SHA256;
    // Any identifier will do: nothing here reads it as what it names.
    const ALGORITHM: OID<'static> = oid::ECDSA_WITH_SHA256;

    fn no_context<'c>() -> &'c [u8] {
        &[]
    }
}

/// A key that refuses to sign when `fails`.
struct ToyKey {
    fails: bool,
}

struct ToySigner {
    absorbed: usize,
    fails: bool,
}

impl Algorithm for ToySigner {
    const ALG_NAME: &'static str = Toy::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = Toy::MAX_SECURITY_STRENGTH;
}

impl VariableLengthSignatureSigner<MAX_LEN> for ToySigner {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        self.absorbed += msg_chunk.len();
    }

    fn finish_signature_into(
        &mut self,
        _: &FinishToken,
        output: &mut [u8; MAX_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        if self.fails {
            return Err(SignatureError::GenericError("the toy key refuses"));
        }
        let len = self.absorbed.min(MAX_LEN);
        output[..len].fill(len as u8);
        Ok(len)
    }
}

impl VariableLengthSigningKey<Toy, MAX_LEN> for ToyKey {
    type VariableLengthSigner<'k> = ToySigner;

    fn create_variable_length_signer(
        &self,
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<ToySigner, SignatureError> {
        assert!(ctx.is_empty(), "a content signer signs with no context");
        rng.next_bytes_exact_out(&mut [0u8; 1])?;
        Ok(ToySigner { absorbed: 0, fails: self.fails })
    }
}

impl VariableLengthOneShotSigningKey<Toy, MAX_LEN> for ToyKey {
    fn sign_variable_length_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        output: &mut [u8; MAX_LEN],
    ) -> Result<usize, SignatureError> {
        sign_variable_length_out_with_signer(
            self.create_variable_length_signer(ctx, rng),
            msg,
            output,
        )
    }
}

struct ToyVerifier(usize);

impl Algorithm for ToyVerifier {
    const ALG_NAME: &'static str = Toy::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = Toy::MAX_SECURITY_STRENGTH;
}

impl SignatureVerifier for ToyVerifier {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        self.0 += msg_chunk.len();
    }

    fn finish_signature_verify(
        &mut self,
        _: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        if sig.len() > MAX_LEN {
            return Err(SignatureError::LengthError("sig"));
        }
        let len = self.0.min(MAX_LEN);
        if sig.len() == len && sig.iter().all(|b| usize::from(*b) == len) {
            Ok(())
        } else {
            Err(SignatureError::SignatureVerificationFailed)
        }
    }
}

impl VerifyingKey<Toy, MAX_LEN> for ToyKey {
    type Verifier<'k> = ToyVerifier;

    fn create_verifier(&self, ctx: &[u8]) -> Result<ToyVerifier, SignatureError> {
        assert!(ctx.is_empty(), "a content verifier verifies with no context");
        if self.fails {
            return Err(SignatureError::GenericError("the toy key refuses"));
        }
        Ok(ToyVerifier(0))
    }
}

impl OneShotVerifyingKey<Toy, MAX_LEN> for ToyKey {
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        verify_with_verifier(self.create_verifier(ctx)?, msg, sig)
    }
}

fn signer(key: &ToyKey) -> VariableLengthKeySigner<'_, Toy, ToyKey, MAX_LEN> {
    VariableLengthKeySigner::new(key, &mut bouncycastle_rng::DefaultRNG::default()).unwrap()
}

#[test]
fn the_value_is_the_signature_at_its_own_length() {
    let key = ToyKey { fails: false };
    for len in [1usize, 5, MAX_LEN] {
        let message = vec![0x11u8; len];

        // in steps, into a buffer longer than the longest value
        let mut by_steps = signer(&key);
        by_steps.do_update(&message[..len / 2]);
        by_steps.do_update(&message[len / 2..]);
        let mut out = [0xA5u8; MAX_LEN + 4];
        assert_eq!(by_steps.do_final_out(&mut out).unwrap(), len);
        assert_eq!(out[..len], vec![len as u8; len]);
        assert!(out[len..MAX_LEN].iter().all(|b| *b == 0));

        // in one call, and allocating: the value alone
        let mut out = [0xA5u8; MAX_LEN];
        assert_eq!(signer(&key).sign_out(&message, &mut out).unwrap(), len);
        assert_eq!(out[..len], vec![len as u8; len]);
        assert!(out[len..].iter().all(|b| *b == 0));
        assert_eq!(signer(&key).sign(&message).unwrap(), vec![len as u8; len]);
    }
}

#[test]
fn it_reports_the_algorithms_identifiers_and_longest_value() {
    let key = ToyKey { fails: false };
    let signer = signer(&key);
    assert_eq!(signer.max_signature_value_len(), MAX_LEN);
    assert_eq!(signer.algorithm_identifier().algorithm, oid::ECDSA_WITH_SHA256);
    assert_eq!(signer.algorithm_identifier().parameters, None);
    assert_eq!(
        signer.digest_algorithm_identifier().unwrap(),
        bouncycastle_pkix::operator::digest_identifier::<SHA256>().unwrap()
    );
    let mut digest = [0u8; MAX_DIGEST_LEN];
    assert_eq!(signer.content_digest_out(b"content", &mut digest).unwrap(), 32);
    assert_eq!(digest[..32], SHA256::hash(b"content")[..]);
}

#[test]
fn a_short_buffer_and_a_refusing_key_leave_nothing() {
    let key = ToyKey { fails: false };
    let mut short = [0xA5u8; MAX_LEN - 1];
    match signer(&key).sign_out(b"abc", &mut short) {
        Err(PKIXError::ASN1(e)) => {
            assert_eq!(*e.kind(), ErrorKind::InsufficientSize { required: MAX_LEN });
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(short, [0u8; MAX_LEN - 1]);

    let key = ToyKey { fails: true };
    let mut out = [0xA5u8; MAX_LEN];
    assert!(matches!(signer(&key).sign_out(b"abc", &mut out), Err(PKIXError::Signature(_))));
    assert_eq!(out, [0u8; MAX_LEN]);
    assert!(matches!(signer(&key).sign(b"abc"), Err(PKIXError::Signature(_))));
}

#[test]
fn a_key_that_cannot_draw_makes_no_signer() {
    let key = ToyKey { fails: false };
    let made = VariableLengthKeySigner::<Toy, _, MAX_LEN>::new(
        &key,
        &mut bouncycastle_core_test_framework::FailingRNG,
    );
    assert!(matches!(made, Err(PKIXError::Signature(SignatureError::RNGError(_)))));
}

#[test]
fn the_provider_verifies_a_value_at_the_length_it_has() {
    let key = ToyKey { fails: false };
    let provider = VariableLengthKeyVerifierProvider::<Toy, _, MAX_LEN>::new(&key);
    let algorithm = signer(&key).algorithm_identifier();
    for len in [1usize, 5, MAX_LEN] {
        let message = vec![0x11u8; len];
        let value = signer(&key).sign(&message).unwrap();
        assert_eq!(value.len(), len);

        let mut verifier = provider.verifier(&algorithm, &value).unwrap();
        verifier.do_update(&message[..len / 2]);
        verifier.do_update(&message[len / 2..]);
        verifier.do_verify_final().unwrap();
        let mut one_pass = provider.one_pass_verifier(&algorithm).unwrap();
        one_pass.do_update(&message);
        one_pass.do_verify_final(&value).unwrap();

        // Not over another message, and not with the zeros of a longest-length buffer.
        let mut verifier = provider.verifier(&algorithm, &value).unwrap();
        verifier.do_update(&message[..len - 1]);
        assert!(matches!(
            verifier.do_verify_final(),
            Err(PKIXError::Signature(SignatureError::SignatureVerificationFailed))
        ));
        let mut padded = value.clone();
        padded.resize(MAX_LEN + 1, 0);
        for end in [len + 1, MAX_LEN + 1] {
            let mut one_pass = provider.one_pass_verifier(&algorithm).unwrap();
            one_pass.do_update(&message);
            assert!(matches!(
                one_pass.do_verify_final(&padded[..end]),
                Err(PKIXError::Signature(_))
            ));
        }
    }
}

#[test]
fn the_provider_serves_its_algorithm_and_digest_alone() {
    let key = ToyKey { fails: false };
    let provider = VariableLengthKeyVerifierProvider::<Toy, _, MAX_LEN>::new(&key);
    let other = AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA384);
    assert!(matches!(provider.verifier(&other, &[1]), Err(PKIXError::AlgorithmMismatch)));
    assert!(matches!(provider.one_pass_verifier(&other), Err(PKIXError::AlgorithmMismatch)));

    let sha256 = bouncycastle_pkix::operator::digest_identifier::<SHA256>().unwrap();
    let mut digest = [0u8; MAX_DIGEST_LEN];
    assert_eq!(provider.content_digest_out(&sha256, b"content", &mut digest).unwrap(), 32);
    assert_eq!(digest[..32], SHA256::hash(b"content")[..]);
    assert!(provider.content_digest_out(&other, b"content", &mut digest).is_err());

    // A key that makes no verifier is the provider's error.
    let key = ToyKey { fails: true };
    let provider = VariableLengthKeyVerifierProvider::<Toy, _, MAX_LEN>::new(&key);
    let algorithm = AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA256);
    assert!(matches!(provider.verifier(&algorithm, &[1]), Err(PKIXError::Signature(_))));
    assert!(matches!(provider.one_pass_verifier(&algorithm), Err(PKIXError::Signature(_))));
}

#[test]
fn the_final_clears_a_buffer_of_any_length_before_it_writes() {
    let key = ToyKey { fails: false };
    let mut by_steps = signer(&key);
    by_steps.do_update(b"abc");
    let mut out = [0xA5u8; MAX_LEN + 4];
    assert_eq!(by_steps.do_final_out(&mut out).unwrap(), 3);
    assert!(out[3..].iter().all(|b| *b == 0));

    let mut short = [0xA5u8; MAX_LEN - 1];
    assert!(signer(&key).do_final_out(&mut short).is_err());
    assert_eq!(short, [0u8; MAX_LEN - 1]);
}
