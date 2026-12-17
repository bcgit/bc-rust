//! The variable-length signing roles of `bouncycastle_core::signature_key`, through the
//! framework's suite, over an algorithm made up for the purpose: `core` has the roles and no
//! algorithm, and the suite has to be shown to pass something and to fail what it should.
//!
//! The algorithm is not a signature scheme. Its "signature" is a randomizer byte and a keyed
//! checksum of the context and the message cut short by up to three bytes, so that its
//! length runs from 6 to 9 bytes; the same key signs and verifies.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    OneShotVerifyingKey, SignatureAlgorithm, VariableLengthOneShotSigningKey,
    VariableLengthSigningKey, VerifyingKey, sign_variable_length_out_with_signer,
    verify_with_verifier,
};
use bouncycastle_core::traits::{
    Algorithm, FinishToken, RNG, RNGExt, SignatureVerifier, VariableLengthSignatureSigner,
};
use bouncycastle_core_test_framework::signature::TestFrameworkSignature;

const MAX_LEN: usize = 9;

/// The made-up algorithm, with a context string of at most 255 bytes.
struct Toy;

impl Algorithm for Toy {
    const ALG_NAME: &'static str = "Toy";
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
}

impl SignatureAlgorithm for Toy {
    type Context<'c> = &'c [u8];
}

/// How a [`ToyKey`] writes what it computed: as the algorithm does, or in one of the ways the
/// suite has to catch.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// Leaves what the buffer held after the signature.
    StaleTail,
    /// Reports the buffer's length, the zeros after the signature included.
    PaddedLength,
    /// Signs without its randomizer.
    NoRandomizer,
    /// Keeps the whole checksum, so that every signature has one length.
    FixedLength,
    /// Fails in its final, after writing.
    FailsInFinal,
}

#[derive(Clone, Copy)]
struct ToyKey {
    key: u64,
    fault: Fault,
}

/// FNV-1a, 64 bits, over one more chunk.
fn absorb(mut state: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        state = (state ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    state
}

struct ToyWorker {
    state: u64,
    randomizer: u8,
    fault: Fault,
}

impl ToyWorker {
    fn new(key: &ToyKey, ctx: &[u8]) -> Result<Self, SignatureError> {
        let len = u8::try_from(ctx.len()).map_err(|_| SignatureError::LengthError("ctx"))?;
        let state = absorb(absorb(key.key, &[len]), ctx);
        Ok(Self { state, randomizer: 0, fault: key.fault })
    }

    /// The signature under `randomizer`: that byte, then the checksum without its last
    /// `randomizer % 4` bytes.
    fn signature(&self, randomizer: u8) -> ([u8; MAX_LEN], usize) {
        let checksum = absorb(self.state, &[randomizer]).to_be_bytes();
        let kept = match self.fault {
            Fault::FixedLength => 8,
            _ => 8 - usize::from(randomizer % 4),
        };
        let mut out = [0u8; MAX_LEN];
        out[0] = randomizer;
        out[1..1 + kept].copy_from_slice(&checksum[..kept]);
        (out, 1 + kept)
    }
}

impl Algorithm for ToyWorker {
    const ALG_NAME: &'static str = Toy::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = Toy::MAX_SECURITY_STRENGTH;
}

impl VariableLengthSignatureSigner<MAX_LEN> for ToyWorker {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        self.state = absorb(self.state, msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        _: &FinishToken,
        output: &mut [u8; MAX_LEN],
    ) -> Result<usize, SignatureError> {
        let (signature, len) = self.signature(self.randomizer);
        match self.fault {
            Fault::StaleTail => output[..len].copy_from_slice(&signature[..len]),
            _ => *output = signature,
        }
        if self.fault == Fault::FailsInFinal {
            return Err(SignatureError::GenericError("the toy's final fails"));
        }
        Ok(if self.fault == Fault::PaddedLength { MAX_LEN } else { len })
    }
}

struct ToyVerifier(ToyWorker);

impl Algorithm for ToyVerifier {
    const ALG_NAME: &'static str = Toy::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = Toy::MAX_SECURITY_STRENGTH;
}

impl SignatureVerifier for ToyVerifier {
    fn do_update(&mut self, msg_chunk: &[u8]) {
        self.0.state = absorb(self.0.state, msg_chunk);
    }

    fn finish_signature_verify(
        &mut self,
        _: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        if sig.len() > MAX_LEN {
            return Err(SignatureError::LengthError("sig"));
        }
        let randomizer = *sig.first().ok_or(SignatureError::SignatureVerificationFailed)?;
        let (expected, len) = self.0.signature(randomizer);
        if sig == &expected[..len] {
            Ok(())
        } else {
            Err(SignatureError::SignatureVerificationFailed)
        }
    }
}

impl VariableLengthSigningKey<Toy, MAX_LEN> for ToyKey {
    type VariableLengthSigner<'k> = ToyWorker;

    fn create_variable_length_signer(
        &self,
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<ToyWorker, SignatureError> {
        let mut worker = ToyWorker::new(self, ctx)?;
        let mut randomizer = [0u8; 1];
        rng.next_bytes_exact_out(&mut randomizer)?;
        if self.fault != Fault::NoRandomizer {
            worker.randomizer = randomizer[0];
        }
        Ok(worker)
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
        if self.fault == Fault::StaleTail {
            // Without the helper's zeroizing, which is what would hide the fault.
            let mut signer = self.create_variable_length_signer(ctx, rng)?;
            signer.do_update(msg);
            return signer.do_final_out(output);
        }
        sign_variable_length_out_with_signer(
            self.create_variable_length_signer(ctx, rng),
            msg,
            output,
        )
    }
}

impl VerifyingKey<Toy, MAX_LEN> for ToyKey {
    type Verifier<'k> = ToyVerifier;

    fn create_verifier(&self, ctx: &[u8]) -> Result<ToyVerifier, SignatureError> {
        Ok(ToyVerifier(ToyWorker::new(self, ctx)?))
    }
}

impl OneShotVerifyingKey<Toy, MAX_LEN> for ToyKey {
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        verify_with_verifier(self.create_verifier(ctx)?, msg, sig)
    }
}

fn pair(fault: Fault) -> Result<(ToyKey, ToyKey), SignatureError> {
    let key = ToyKey { key: 0x0123_4567_89AB_CDEF, fault };
    Ok((key, key))
}

#[test]
fn the_suite_passes_an_algorithm_whose_signatures_vary_in_length() {
    TestFrameworkSignature::new()
        .test_variable_length_signature::<Toy, _, _, MAX_LEN>(|| pair(Fault::None), true);
}

#[test]
fn the_suite_passes_one_whose_signatures_have_one_length_when_told_so() {
    TestFrameworkSignature::new()
        .test_variable_length_signature::<Toy, _, _, MAX_LEN>(|| pair(Fault::FixedLength), false);
}

#[test]
#[should_panic(expected = "of 64 signatures were shorter")]
fn the_suite_fails_one_length_where_they_are_to_vary() {
    TestFrameworkSignature::new()
        .test_variable_length_signature::<Toy, _, _, MAX_LEN>(|| pair(Fault::FixedLength), true);
}

#[test]
#[should_panic(expected = "a signature shorter than the one length")]
fn the_suite_fails_varying_lengths_where_there_is_to_be_one() {
    TestFrameworkSignature::new()
        .test_variable_length_signature::<Toy, _, _, MAX_LEN>(|| pair(Fault::None), false);
}

#[test]
#[should_panic(expected = "bytes after the signature")]
fn the_suite_fails_a_signer_that_leaves_the_buffers_old_contents() {
    TestFrameworkSignature::new()
        .test_variable_length_signature::<Toy, _, _, MAX_LEN>(|| pair(Fault::StaleTail), true);
}

#[test]
#[should_panic(expected = "SignatureVerificationFailed")]
fn the_suite_fails_a_signer_that_counts_the_zeros_after_the_signature() {
    TestFrameworkSignature::new()
        .test_variable_length_signature::<Toy, _, _, MAX_LEN>(|| pair(Fault::PaddedLength), true);
}

#[test]
#[should_panic(expected = "two signatures must differ")]
fn the_suite_fails_a_signer_that_draws_nothing() {
    TestFrameworkSignature::new()
        .test_variable_length_signature::<Toy, _, _, MAX_LEN>(|| pair(Fault::NoRandomizer), false);
}

/// The algorithm's final is not trusted to clear what it wrote before it failed: each
/// provided final, and the one-shot helper, leaves the buffer zero.
#[test]
fn an_error_from_the_final_leaves_the_buffer_zero() {
    let (_, key) = pair(Fault::FailsInFinal).unwrap();
    let mut rng = bouncycastle_core::hazmat::FixedSeedRNG::new([7u8; 4]);
    let mut signer = |msg: &[u8]| {
        let mut signer = key.create_variable_length_signer(b"", &mut rng).unwrap();
        signer.do_update(msg);
        signer
    };

    let mut out = [0xA5u8; MAX_LEN];
    assert!(matches!(signer(b"msg").do_final_out(&mut out), Err(SignatureError::GenericError(_))));
    assert_eq!(out, [0u8; MAX_LEN]);

    let boxed: Box<dyn VariableLengthSignatureSigner<MAX_LEN>> = Box::new(signer(b"msg"));
    let mut out = [0xA5u8; MAX_LEN];
    assert!(matches!(boxed.do_final_out_boxed(&mut out), Err(SignatureError::GenericError(_))));
    assert_eq!(out, [0u8; MAX_LEN]);

    let mut out = [0xA5u8; MAX_LEN];
    assert!(matches!(
        key.sign_variable_length_out(b"msg", b"", &mut rng, &mut out),
        Err(SignatureError::GenericError(_))
    ));
    assert_eq!(out, [0u8; MAX_LEN]);
}
