//! Generic behaviour tests for the signature role traits of `bouncycastle_core::signature_key`
//! and the workers they produce.

use crate::{DUMMY_SEED, FailingRNG, ShortRNG};
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicPreHashSigningKey, DeterministicSigningKey,
    OneShotSigningKey, OneShotVerifyingKey, PreHashAlgorithm, PreHashSigningKey,
    PreHashVerifyingKey, SignatureAlgorithm, SignatureFirstVerifyingKey, SigningKey,
    VariableLengthSigningKey, VerifyingKey,
};
use bouncycastle_core::traits::{
    AlgorithmInfo, CollisionResistantHash, HashOneShot, PrivateKey, PublicKey, RNG,
    SignatureFirstVerifier, SignatureSigner, SignatureVerifier, VariableLengthSignatureSigner,
};

const MSG: &[u8] = b"The quick brown fox jumped over the lazy dog";

/// The contexts the suites sign and verify under, for one
/// [`SignatureAlgorithm::Context`] type: implemented here for `()` and for a context string, and
/// by a crate whose algorithm has a context type of its own.
pub trait TestContext: Copy {
    /// What an application with nothing to bind passes: `()`, or the empty string.
    fn none() -> Self;

    /// Two contexts that differ from each other and from [`none`](Self::none), so that a
    /// signature under one must not verify under another; `None` for a type with one value.
    fn distinct() -> Option<(Self, Self)>;

    /// A context the algorithm must refuse with a `LengthError`, if the type has one.
    fn too_long() -> Option<Self>;
}

impl TestContext for () {
    fn none() -> Self {}

    fn distinct() -> Option<(Self, Self)> {
        None
    }

    fn too_long() -> Option<Self> {
        None
    }
}

impl TestContext for &'static [u8] {
    fn none() -> Self {
        &[]
    }

    fn distinct() -> Option<(Self, Self)> {
        Some((b"ctx A", b"ctx B"))
    }

    fn too_long() -> Option<Self> {
        Some(&[0u8; 256])
    }
}

fn no_ctx<A: SignatureAlgorithm>() -> A::Context<'static>
where
    A::Context<'static>: TestContext,
{
    TestContext::none()
}

/// A context where one is as good as another: not [`TestContext::none`] where the type has more
/// than that.
fn any_ctx<A: SignatureAlgorithm>() -> A::Context<'static>
where
    A::Context<'static>: TestContext,
{
    match <A::Context<'static>>::distinct() {
        Some((a, _)) => a,
        None => TestContext::none(),
    }
}

/// Instance of the test framework.
pub struct TestFrameworkSignature;

impl Default for TestFrameworkSignature {
    fn default() -> Self {
        Self::new()
    }
}

impl TestFrameworkSignature {
    /// A new instance.
    pub fn new() -> Self {
        Self
    }

    /// Every member of [`SigningKey`] and [`VerifyingKey`], of the workers they produce and of
    /// the one-shot roles that come with them, for one algorithm `A` over the key pair `keygen`
    /// returns. The randomness comes from a [`FixedSeedRNG`] whose consecutive 32-byte draws
    /// differ, so the run is repeatable and two signatures of one message still get different
    /// randomizers.
    ///
    /// `run_full_bitflipping_tests` verifies a signature with each of its bits flipped in turn,
    /// which takes a while for a large signature.
    pub fn test_signature<
        A: SignatureAlgorithm,
        PK: VerifyingKey<A, SIG_LEN>,
        SK: SigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
        run_full_bitflipping_tests: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        // The seed cycles, so it is longer than any one draw: a 64-byte seed hands two 64-byte
        // RSASSA-PSS/SHA-512 salts the same bytes, and the "two signatures differ" check fails.
        let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| i as u8));
        let (pk, sk) = keygen().unwrap();

        self.check_one_shots(&pk, &sk, &mut rng, run_full_bitflipping_tests);

        // streaming signer, in one chunk and in many; the worker names its algorithm
        let ctx = any_ctx::<A>();
        let mut signer = sk.create_signer(ctx, &mut rng).unwrap();
        assert_eq!(signer.alg_name(), A::ALG_NAME);
        assert_eq!(signer.max_security_strength(), A::MAX_SECURITY_STRENGTH);
        signer.do_update(DUMMY_SEED);
        let sig = signer.do_final().unwrap();
        pk.verify(DUMMY_SEED, ctx, &sig).unwrap();

        let mut signer = sk.create_signer(ctx, &mut rng).unwrap();
        for chunk in DUMMY_SEED.chunks(100) {
            signer.do_update(chunk);
        }
        let mut out = [0u8; SIG_LEN];
        assert_eq!(signer.do_final_out(&mut out).unwrap(), SIG_LEN);
        pk.verify(DUMMY_SEED, ctx, &out).unwrap();

        // the workers can be held as trait objects
        let mut signer = sk.create_signer(no_ctx::<A>(), &mut rng).unwrap();
        let dyn_signer: &mut dyn SignatureSigner<SIG_LEN> = &mut signer;
        assert_eq!(dyn_signer.alg_name(), A::ALG_NAME);
        dyn_signer.do_update(MSG);
        let sig_dyn = signer.do_final().unwrap();
        let mut verifier = pk.create_verifier(no_ctx::<A>()).unwrap();
        let dyn_verifier: &mut dyn SignatureVerifier = &mut verifier;
        assert_eq!(dyn_verifier.alg_name(), A::ALG_NAME);
        dyn_verifier.do_update(MSG);
        verifier.do_verify_final(&sig_dyn).unwrap();

        // and, held as `Box<dyn ..>`, finished through their `_boxed` finals
        let mut boxed_signer: Box<dyn SignatureSigner<SIG_LEN> + '_> =
            Box::new(sk.create_signer(no_ctx::<A>(), &mut rng).unwrap());
        boxed_signer.do_update(MSG);
        let mut sig_boxed = [0u8; SIG_LEN];
        assert_eq!(boxed_signer.do_final_out_boxed(&mut sig_boxed).unwrap(), SIG_LEN);
        pk.verify(MSG, no_ctx::<A>(), &sig_boxed).unwrap();
        let boxed_verifier = |msg: &[u8]| {
            let mut verifier: Box<dyn SignatureVerifier + '_> =
                Box::new(pk.create_verifier(no_ctx::<A>()).unwrap());
            verifier.do_update(msg);
            verifier
        };
        boxed_verifier(MSG).do_verify_final_boxed(&sig_boxed).unwrap();
        assert!(matches!(
            boxed_verifier(b"this is the wrong message").do_verify_final_boxed(&sig_boxed),
            Err(SignatureError::SignatureVerificationFailed)
        ));

        // a context the algorithm does not take is refused at construction
        if let Some(long) = <A::Context<'static>>::too_long() {
            assert!(matches!(
                sk.create_signer(long, &mut rng),
                Err(SignatureError::LengthError(_))
            ));
        }
        self.check_streaming_verifier(&pk, &sig);
    }

    /// Every member of [`VariableLengthSigningKey`], of the worker it produces and of the
    /// one-shot role that comes with it, against [`VerifyingKey`] over the same greatest
    /// length, for one algorithm `A` over the key pair `keygen` returns. The randomness comes
    /// from a [`FixedSeedRNG`] whose seed is a prime number of bytes long, so that the draws of
    /// the signatures made here differ whatever number of bytes each takes.
    ///
    /// `lengths_vary` says whether the algorithm's signatures do differ in length: the suite
    /// then requires that some of the 64 it makes of whole messages are shorter than
    /// `MAX_SIG_LEN`, and otherwise that each is `MAX_SIG_LEN` bytes, as for a key that also
    /// has the fixed-length role.
    pub fn test_variable_length_signature<
        A: SignatureAlgorithm,
        PK: VerifyingKey<A, MAX_SIG_LEN>,
        SK: VariableLengthSigningKey<A, MAX_SIG_LEN>,
        const MAX_SIG_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
        lengths_vary: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 251, _>(|i| i as u8));
        let (pk, sk) = keygen().unwrap();

        // What a signing call owes: a length the buffer holds, and nothing after it.
        let check = |out: &[u8; MAX_SIG_LEN], len: usize| {
            assert!((1..=MAX_SIG_LEN).contains(&len), "a signature of {len} bytes");
            assert!(out[len..].iter().all(|b| *b == 0), "bytes after the signature");
            assert!(lengths_vary || len == MAX_SIG_LEN, "a signature shorter than the one length");
        };

        // one-shot round trips, the buffer's old contents gone; the lengths seen on the way
        let mut shorter = 0usize;
        let mut previous = ([0u8; MAX_SIG_LEN], 0usize);
        for _ in 0..64 {
            let mut out = [0xA5u8; MAX_SIG_LEN];
            let len = sk.sign_variable_length_out(MSG, no_ctx::<A>(), &mut rng, &mut out).unwrap();
            check(&out, len);
            pk.verify(MSG, no_ctx::<A>(), &out[..len]).unwrap();
            if len < MAX_SIG_LEN {
                shorter += 1;
                // The zeros after a signature are no part of it.
                assert!(pk.verify(MSG, no_ctx::<A>(), &out[..len + 1]).is_err());
                assert!(pk.verify(MSG, no_ctx::<A>(), &out).is_err());
            }
            assert!(pk.verify(MSG, no_ctx::<A>(), &out[..len - 1]).is_err());
            assert_ne!((out, len), previous, "two signatures must differ");
            previous = (out, len);
        }
        assert_eq!(shorter > 0, lengths_vary, "{shorter} of 64 signatures were shorter");
        let (sig, sig_len) = previous;
        let sig = &sig[..sig_len];

        // a long message
        let mut out = [0xA5u8; MAX_SIG_LEN];
        let len =
            sk.sign_variable_length_out(DUMMY_SEED, no_ctx::<A>(), &mut rng, &mut out).unwrap();
        check(&out, len);
        pk.verify(DUMMY_SEED, no_ctx::<A>(), &out[..len]).unwrap();

        // a signature is one message's, whole, and is no longer than the greatest length
        assert!(matches!(
            pk.verify(b"this is the wrong message", no_ctx::<A>(), sig),
            Err(SignatureError::SignatureVerificationFailed)
        ));
        let mut flipped = sig.to_vec();
        for bit in 0..sig_len * 8 {
            flipped[bit / 8] ^= 1 << (bit % 8);
            assert!(pk.verify(MSG, no_ctx::<A>(), &flipped).is_err(), "bit {bit} flipped");
            flipped[bit / 8] ^= 1 << (bit % 8);
        }
        let mut too_long = vec![0u8; MAX_SIG_LEN + 1];
        too_long[..sig_len].copy_from_slice(sig);
        assert!(matches!(
            pk.verify(MSG, no_ctx::<A>(), &too_long),
            Err(SignatureError::LengthError(_))
        ));

        // nothing stale is left when the RNG fails, or writes fewer bytes than it was asked for
        let mut out = [0xA5u8; MAX_SIG_LEN];
        assert!(matches!(
            sk.sign_variable_length_out(MSG, no_ctx::<A>(), &mut FailingRNG, &mut out),
            Err(SignatureError::RNGError(_))
        ));
        assert_eq!(out, [0u8; MAX_SIG_LEN]);
        let mut out = [0xA5u8; MAX_SIG_LEN];
        assert!(matches!(
            sk.sign_variable_length_out(MSG, no_ctx::<A>(), &mut ShortRNG, &mut out),
            Err(SignatureError::RNGError(_))
        ));
        assert_eq!(out, [0u8; MAX_SIG_LEN]);

        // a context is bound into the signature, and one too long is refused
        if let Some((a, b)) = <A::Context<'static>>::distinct() {
            let mut out = [0u8; MAX_SIG_LEN];
            let len = sk.sign_variable_length_out(MSG, a, &mut rng, &mut out).unwrap();
            pk.verify(MSG, a, &out[..len]).unwrap();
            for other in [b, no_ctx::<A>()] {
                assert!(matches!(
                    pk.verify(MSG, other, &out[..len]),
                    Err(SignatureError::SignatureVerificationFailed)
                ));
            }
        }
        if let Some(long) = <A::Context<'static>>::too_long() {
            let mut out = [0xA5u8; MAX_SIG_LEN];
            assert!(matches!(
                sk.sign_variable_length_out(MSG, long, &mut rng, &mut out),
                Err(SignatureError::LengthError(_))
            ));
            assert_eq!(out, [0u8; MAX_SIG_LEN]);
            assert!(matches!(
                sk.create_variable_length_signer(long, &mut rng),
                Err(SignatureError::LengthError(_))
            ));
        }

        // the streaming signer, in one chunk and in many; the worker names its algorithm
        let ctx = any_ctx::<A>();
        let mut signer = sk.create_variable_length_signer(ctx, &mut rng).unwrap();
        assert_eq!(signer.alg_name(), A::ALG_NAME);
        assert_eq!(signer.max_security_strength(), A::MAX_SECURITY_STRENGTH);
        signer.do_update(DUMMY_SEED);
        let mut one_chunk = [0xA5u8; MAX_SIG_LEN];
        let len = signer.do_final_out(&mut one_chunk).unwrap();
        check(&one_chunk, len);
        pk.verify(DUMMY_SEED, ctx, &one_chunk[..len]).unwrap();

        let mut signer = sk.create_variable_length_signer(ctx, &mut rng).unwrap();
        for chunk in DUMMY_SEED.chunks(100) {
            signer.do_update(chunk);
        }
        let mut out = [0xA5u8; MAX_SIG_LEN];
        let len = signer.do_final_out(&mut out).unwrap();
        check(&out, len);
        assert_ne!(out, one_chunk, "two signatures must differ");

        // ... against the streaming verifier, which names its algorithm too
        let verifier = |msg: &[u8]| {
            let mut verifier = pk.create_verifier(ctx).unwrap();
            assert_eq!(verifier.alg_name(), A::ALG_NAME);
            for chunk in msg.chunks(64) {
                verifier.do_update(chunk);
            }
            verifier
        };
        verifier(DUMMY_SEED).do_verify_final(&out[..len]).unwrap();
        assert!(matches!(
            verifier(MSG).do_verify_final(&out[..len]),
            Err(SignatureError::SignatureVerificationFailed)
        ));
        assert!(verifier(DUMMY_SEED).do_verify_final(&out[..len - 1]).is_err());

        // the worker can be held as a trait object, and as a box finished through `_boxed`
        let mut signer = sk.create_variable_length_signer(no_ctx::<A>(), &mut rng).unwrap();
        let dyn_signer: &mut dyn VariableLengthSignatureSigner<MAX_SIG_LEN> = &mut signer;
        assert_eq!(dyn_signer.alg_name(), A::ALG_NAME);
        dyn_signer.do_update(MSG);
        let mut out = [0xA5u8; MAX_SIG_LEN];
        let len = signer.do_final_out(&mut out).unwrap();
        check(&out, len);
        pk.verify(MSG, no_ctx::<A>(), &out[..len]).unwrap();

        let mut boxed: Box<dyn VariableLengthSignatureSigner<MAX_SIG_LEN> + '_> =
            Box::new(sk.create_variable_length_signer(no_ctx::<A>(), &mut rng).unwrap());
        boxed.do_update(MSG);
        let mut out = [0xA5u8; MAX_SIG_LEN];
        let len = boxed.do_final_out_boxed(&mut out).unwrap();
        check(&out, len);
        let mut verifier: Box<dyn SignatureVerifier + '_> =
            Box::new(pk.create_verifier(no_ctx::<A>()).unwrap());
        verifier.do_update(MSG);
        verifier.do_verify_final_boxed(&out[..len]).unwrap();
    }

    /// Every member of [`DeterministicSigningKey`] and [`VerifyingKey`], of the workers they
    /// produce and of the one-shot roles that come with them, for one algorithm `A` over the key
    /// pair `keygen` returns.
    pub fn test_deterministic_signature<
        A: SignatureAlgorithm,
        PK: VerifyingKey<A, SIG_LEN>,
        SK: DeterministicSigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
        run_full_bitflipping_tests: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        let (pk, sk) = keygen().unwrap();

        self.check_deterministic_one_shots(&pk, &sk, run_full_bitflipping_tests);

        // streaming signer, in one chunk and in many, equals the one-shot
        let ctx = any_ctx::<A>();
        let sig = sk.sign_deterministic(DUMMY_SEED, ctx).unwrap();
        let mut signer = sk.create_signer_deterministic(ctx).unwrap();
        // A deterministic variant may name how it picks its nonce (`ECDetDSA-P256` for RFC 6979
        // under the `ECDSAP256` marker), so only the strength is pinned to the marker here.
        assert!(!signer.alg_name().is_empty());
        assert_eq!(signer.max_security_strength(), A::MAX_SECURITY_STRENGTH);
        signer.do_update(DUMMY_SEED);
        assert_eq!(signer.do_final().unwrap(), sig);

        let mut signer = sk.create_signer_deterministic(ctx).unwrap();
        for chunk in DUMMY_SEED.chunks(100) {
            signer.do_update(chunk);
        }
        let mut out = [0u8; SIG_LEN];
        assert_eq!(signer.do_final_out(&mut out).unwrap(), SIG_LEN);
        assert_eq!(out, sig);

        // a context the algorithm does not take is refused at construction
        if let Some(long) = <A::Context<'static>>::too_long() {
            assert!(matches!(
                sk.create_signer_deterministic(long),
                Err(SignatureError::LengthError(_))
            ));
        }
        let mut signer = sk.create_signer_deterministic(no_ctx::<A>()).unwrap();
        signer.do_update(MSG);
        assert_eq!(signer.do_final().unwrap(), sk.sign_deterministic(MSG, no_ctx::<A>()).unwrap());
        self.check_streaming_verifier(&pk, &sig);
    }

    /// Every member of [`OneShotSigningKey`] and [`OneShotVerifyingKey`], for a key pair that
    /// may have no streaming role. [`test_signature`](Self::test_signature) runs the same checks
    /// on a pair that has one.
    pub fn test_one_shot_signature<
        A: SignatureAlgorithm,
        PK: OneShotVerifyingKey<A, SIG_LEN>,
        SK: OneShotSigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
        run_full_bitflipping_tests: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| i as u8));
        let (pk, sk) = keygen().unwrap();
        self.check_one_shots(&pk, &sk, &mut rng, run_full_bitflipping_tests);
    }

    /// Every member of [`DeterministicOneShotSigningKey`] and [`OneShotVerifyingKey`], for a key
    /// pair that may have no streaming role.
    /// [`test_deterministic_signature`](Self::test_deterministic_signature) runs the same checks
    /// on a pair that has one.
    pub fn test_deterministic_one_shot_signature<
        A: SignatureAlgorithm,
        PK: OneShotVerifyingKey<A, SIG_LEN>,
        SK: DeterministicOneShotSigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
        run_full_bitflipping_tests: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        let (pk, sk) = keygen().unwrap();
        self.check_deterministic_one_shots(&pk, &sk, run_full_bitflipping_tests);
    }

    /// Every member of [`SignatureFirstVerifyingKey`] and of the worker it produces, against
    /// the key's one-shot verify. `sign` signs a message under a context with the private key
    /// of `pk`.
    pub fn test_signature_first_verifier<
        A: SignatureAlgorithm,
        PK: SignatureFirstVerifyingKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        pk: &PK,
        sign: impl Fn(&[u8], A::Context<'static>) -> [u8; SIG_LEN],
    ) where
        A::Context<'static>: TestContext,
    {
        let ctx = any_ctx::<A>();
        let sig = sign(DUMMY_SEED, ctx);
        pk.verify(DUMMY_SEED, ctx, &sig).unwrap();

        // in one chunk and in many, an empty one among them
        let mut verifier = pk.create_verifier_for(&sig, ctx).unwrap();
        assert_eq!(verifier.alg_name(), A::ALG_NAME);
        verifier.do_update(DUMMY_SEED);
        verifier.do_verify_final().unwrap();

        let mut verifier = pk.create_verifier_for(&sig, ctx).unwrap();
        for chunk in DUMMY_SEED.chunks(100) {
            verifier.do_update(chunk);
            verifier.do_update(&[]);
        }
        verifier.do_verify_final().unwrap();

        // the final of a worker in a box
        let mut verifier = pk.create_verifier_for(&sig, ctx).unwrap();
        verifier.do_update(DUMMY_SEED);
        let verifier: Box<dyn SignatureFirstVerifier + '_> = Box::new(verifier);
        verifier.do_verify_final_boxed().unwrap();

        // the wrong message, and no message
        let failed = Err(SignatureError::SignatureVerificationFailed);
        let mut verifier = pk.create_verifier_for(&sig, ctx).unwrap();
        verifier.do_update(b"this is the wrong message");
        assert_eq!(verifier.do_verify_final(), failed);
        assert_eq!(pk.create_verifier_for(&sig, ctx).unwrap().do_verify_final(), failed);

        // a signature changed at either end or in the middle is refused by the final, or
        // where the verifier is made, as the one-shot refuses it
        for at in [0, SIG_LEN / 2, SIG_LEN - 1] {
            let mut changed = sig;
            changed[at] ^= 1;
            let pieces = pk.create_verifier_for(&changed, ctx).and_then(|mut verifier| {
                verifier.do_update(DUMMY_SEED);
                verifier.do_verify_final()
            });
            assert_eq!(pieces, failed);
            assert_eq!(pk.verify(DUMMY_SEED, ctx, &changed), failed);
        }

        // a signature of the wrong length is refused where the verifier is made
        let mut too_long = vec![1u8; SIG_LEN + 2];
        too_long[..SIG_LEN].copy_from_slice(&sig);
        for wrong in [&too_long[..], &sig[..SIG_LEN - 1], &[]] {
            assert!(matches!(
                pk.create_verifier_for(wrong, ctx),
                Err(SignatureError::LengthError(_))
            ));
        }

        // and so is a context the algorithm does not take
        if let Some(long) = <A::Context<'static>>::too_long() {
            assert!(matches!(
                pk.create_verifier_for(&sig, long),
                Err(SignatureError::LengthError(_))
            ));
        }

        // a signature under one context does not verify under another
        if let Some((a, b)) = <A::Context<'static>>::distinct() {
            let sig = sign(MSG, a);
            let verify = |ctx| {
                let mut verifier = pk.create_verifier_for(&sig, ctx).unwrap();
                verifier.do_update(MSG);
                verifier.do_verify_final()
            };
            verify(a).unwrap();
            assert_eq!(verify(b), failed);
            assert_eq!(verify(TestContext::none()), failed);
        }
    }

    /// The hedged one-shots against the one-shot verify.
    fn check_one_shots<
        A: SignatureAlgorithm,
        PK: OneShotVerifyingKey<A, SIG_LEN>,
        SK: OneShotSigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        pk: &PK,
        sk: &SK,
        rng: &mut dyn RNG,
        every_bit: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        // round trip, on a short message and a long one; two signatures of one message differ
        let sig = sk.sign(MSG, no_ctx::<A>(), rng).unwrap();
        pk.verify(MSG, no_ctx::<A>(), &sig).unwrap();
        assert_ne!(sig, sk.sign(MSG, no_ctx::<A>(), rng).unwrap(), "two signatures must differ");
        let long = sk.sign(DUMMY_SEED, no_ctx::<A>(), rng).unwrap();
        pk.verify(DUMMY_SEED, no_ctx::<A>(), &long).unwrap();

        // `_out` overwrites what was in the buffer and reports the length
        let mut out = [0xA5u8; SIG_LEN];
        assert_eq!(sk.sign_out(MSG, no_ctx::<A>(), rng, &mut out).unwrap(), SIG_LEN);
        pk.verify(MSG, no_ctx::<A>(), &out).unwrap();

        // ... and leaves nothing stale in it when the RNG fails
        let mut out = [0xA5u8; SIG_LEN];
        assert!(matches!(
            sk.sign_out(MSG, no_ctx::<A>(), &mut FailingRNG, &mut out),
            Err(SignatureError::RNGError(_))
        ));
        assert_eq!(out, [0u8; SIG_LEN]);
        assert!(matches!(
            sk.sign(MSG, no_ctx::<A>(), &mut FailingRNG),
            Err(SignatureError::RNGError(_))
        ));
        // ... and when it writes fewer bytes than it was asked for
        let mut out = [0xA5u8; SIG_LEN];
        assert!(matches!(
            sk.sign_out(MSG, no_ctx::<A>(), &mut ShortRNG, &mut out),
            Err(SignatureError::RNGError(_))
        ));
        assert_eq!(out, [0u8; SIG_LEN]);

        // a context is bound into the signature, and one too long is refused, the buffer of
        // `_out` left with nothing stale in it
        let sig_ctx = <A::Context<'static>>::distinct().map(|(a, _)| sk.sign(MSG, a, rng).unwrap());
        if let Some(long) = <A::Context<'static>>::too_long() {
            let mut out = [0xA5u8; SIG_LEN];
            assert!(matches!(
                sk.sign_out(MSG, long, rng, &mut out),
                Err(SignatureError::LengthError(_))
            ));
            assert_eq!(out, [0u8; SIG_LEN]);
        }

        self.check_one_shot_verify(pk, &sig, sig_ctx.as_ref(), every_bit);
    }

    /// The deterministic one-shots against the one-shot verify.
    fn check_deterministic_one_shots<
        A: SignatureAlgorithm,
        PK: OneShotVerifyingKey<A, SIG_LEN>,
        SK: DeterministicOneShotSigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        pk: &PK,
        sk: &SK,
        every_bit: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        // round trip, on a short message and a long one; the same inputs give the same signature
        let sig = sk.sign_deterministic(MSG, no_ctx::<A>()).unwrap();
        pk.verify(MSG, no_ctx::<A>(), &sig).unwrap();
        assert_eq!(sig, sk.sign_deterministic(MSG, no_ctx::<A>()).unwrap());
        let long = sk.sign_deterministic(DUMMY_SEED, no_ctx::<A>()).unwrap();
        pk.verify(DUMMY_SEED, no_ctx::<A>(), &long).unwrap();
        assert_ne!(sig, long);

        // `_out` overwrites what was in the buffer and reports the length
        let mut out = [0xA5u8; SIG_LEN];
        assert_eq!(sk.sign_deterministic_out(MSG, no_ctx::<A>(), &mut out).unwrap(), SIG_LEN);
        assert_eq!(out, sig);

        // a context is bound into the signature, and one too long is refused, the buffer of
        // `_out` left with nothing stale in it
        let sig_ctx =
            <A::Context<'static>>::distinct().map(|(a, _)| sk.sign_deterministic(MSG, a).unwrap());
        if let Some(sig_ctx) = sig_ctx {
            assert_ne!(sig, sig_ctx);
        }
        if let Some(long) = <A::Context<'static>>::too_long() {
            let mut out = [0xA5u8; SIG_LEN];
            assert!(matches!(
                sk.sign_deterministic_out(MSG, long, &mut out),
                Err(SignatureError::LengthError(_))
            ));
            assert_eq!(out, [0u8; SIG_LEN]);
        }

        self.check_one_shot_verify(pk, &sig, sig_ctx.as_ref(), every_bit);
    }

    /// What the one-shot verify accepts and refuses: `sig` is over [`MSG`] with no context,
    /// `sig_ctx` over [`MSG`] under the first of [`TestContext::distinct`], where there is one.
    fn check_one_shot_verify<
        A: SignatureAlgorithm,
        PK: OneShotVerifyingKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        pk: &PK,
        sig: &[u8; SIG_LEN],
        sig_ctx: Option<&[u8; SIG_LEN]>,
        every_bit: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        // the wrong message
        assert!(matches!(
            pk.verify(b"this is the wrong message", no_ctx::<A>(), sig),
            Err(SignatureError::SignatureVerificationFailed)
        ));

        // a signature under one context verifies under no other
        if let (Some((a, b)), Some(sig_ctx)) = (<A::Context<'static>>::distinct(), sig_ctx) {
            pk.verify(MSG, a, sig_ctx).unwrap();
            assert!(matches!(
                pk.verify(MSG, b, sig_ctx),
                Err(SignatureError::SignatureVerificationFailed)
            ));
            assert!(matches!(
                pk.verify(MSG, no_ctx::<A>(), sig_ctx),
                Err(SignatureError::SignatureVerificationFailed)
            ));
            assert!(matches!(
                pk.verify(MSG, a, sig),
                Err(SignatureError::SignatureVerificationFailed)
            ));
        }
        if let Some(long) = <A::Context<'static>>::too_long() {
            assert!(matches!(pk.verify(MSG, long, sig), Err(SignatureError::LengthError(_))));
        }

        // a signature of the wrong length
        let mut too_long = vec![1u8; SIG_LEN + 2];
        too_long[..SIG_LEN].copy_from_slice(sig);
        assert!(matches!(
            pk.verify(MSG, no_ctx::<A>(), &too_long),
            Err(SignatureError::LengthError(_))
        ));
        assert!(matches!(
            pk.verify(MSG, no_ctx::<A>(), &sig[..SIG_LEN - 1]),
            Err(SignatureError::LengthError(_))
        ));

        Self::check_corrupted_signatures(pk, MSG, sig, every_bit);
    }

    /// The streaming verifier: `sig` is over [`DUMMY_SEED`] under the suites' streaming context.
    fn check_streaming_verifier<
        A: SignatureAlgorithm,
        PK: VerifyingKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        pk: &PK,
        sig: &[u8; SIG_LEN],
    ) where
        A::Context<'static>: TestContext,
    {
        // in one chunk and in many
        let ctx = any_ctx::<A>();
        let mut verifier = pk.create_verifier(ctx).unwrap();
        assert_eq!(verifier.alg_name(), A::ALG_NAME);
        verifier.do_update(DUMMY_SEED);
        verifier.do_verify_final(sig).unwrap();

        let mut verifier = pk.create_verifier(ctx).unwrap();
        for chunk in DUMMY_SEED.chunks(100) {
            verifier.do_update(chunk);
        }
        verifier.do_verify_final(sig).unwrap();

        // the wrong message
        let mut verifier = pk.create_verifier(ctx).unwrap();
        verifier.do_update(b"this is the wrong message");
        assert!(matches!(
            verifier.do_verify_final(sig),
            Err(SignatureError::SignatureVerificationFailed)
        ));

        // a signature of the wrong length
        let mut too_long = vec![1u8; SIG_LEN + 2];
        too_long[..SIG_LEN].copy_from_slice(sig);
        let mut verifier = pk.create_verifier(ctx).unwrap();
        verifier.do_update(DUMMY_SEED);
        assert!(matches!(verifier.do_verify_final(&too_long), Err(SignatureError::LengthError(_))));

        // a context the algorithm does not take is refused at construction
        if let Some(long) = <A::Context<'static>>::too_long() {
            assert!(matches!(pk.create_verifier(long), Err(SignatureError::LengthError(_))));
        }
        // and the signature does not verify under another context
        if <A::Context<'static>>::distinct().is_some() {
            let mut verifier = pk.create_verifier(no_ctx::<A>()).unwrap();
            verifier.do_update(DUMMY_SEED);
            assert!(matches!(
                verifier.do_verify_final(sig),
                Err(SignatureError::SignatureVerificationFailed)
            ));
        }
    }

    /// Every member of [`PreHashSigningKey`] and [`PreHashVerifyingKey`], against the streaming
    /// and one-shot roles of the same keys: a digest made with the key's `Hash` is signed and
    /// verified as the message it is the digest of. The roles over the message are
    /// [`test_signature`](Self::test_signature)'s job.
    pub fn test_ph_signature<
        A: PreHashAlgorithm,
        PK: PreHashVerifyingKey<A, SIG_LEN>,
        SK: PreHashSigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
        run_full_bitflipping_tests: bool,
    ) where
        A::Hash: CollisionResistantHash,
        A::Context<'static>: TestContext,
    {
        let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| i as u8));
        let (pk, sk) = keygen().unwrap();
        let ph = A::Hash::hash(DUMMY_SEED);

        // the streaming signer hashes the message itself
        let mut signer = sk.create_signer(any_ctx::<A>(), &mut rng).unwrap();
        assert_eq!(signer.alg_name(), A::ALG_NAME);
        for chunk in DUMMY_SEED.chunks(100) {
            signer.do_update(chunk);
        }
        let sig = signer.do_final().unwrap();

        // ... and its signature verifies over the message and over the digest alike
        let mut verifier = pk.create_verifier(any_ctx::<A>()).unwrap();
        assert_eq!(verifier.alg_name(), A::ALG_NAME);
        verifier.do_update(DUMMY_SEED);
        verifier.do_verify_final(&sig).unwrap();
        pk.verify_ph(&ph, any_ctx::<A>(), &sig).unwrap();

        // the one-shots over the digest
        let sig = sk.sign_ph(&ph, any_ctx::<A>(), &mut rng).unwrap();
        pk.verify_ph(&ph, any_ctx::<A>(), &sig).unwrap();
        let mut verifier = pk.create_verifier(any_ctx::<A>()).unwrap();
        for chunk in DUMMY_SEED.chunks(100) {
            verifier.do_update(chunk);
        }
        verifier.do_verify_final(&sig).unwrap();
        pk.verify(DUMMY_SEED, any_ctx::<A>(), &sig).unwrap();

        let mut out = [0u8; SIG_LEN];
        assert_eq!(sk.sign_ph_out(&ph, any_ctx::<A>(), &mut rng, &mut out).unwrap(), SIG_LEN);
        pk.verify_ph(&ph, any_ctx::<A>(), &out).unwrap();

        // a signature over a digest is one over that digest's message, and no other
        assert!(matches!(
            pk.verify(MSG, any_ctx::<A>(), &sig),
            Err(SignatureError::SignatureVerificationFailed)
        ));
        assert!(matches!(
            pk.verify_ph(&A::Hash::hash(MSG), any_ctx::<A>(), &sig),
            Err(SignatureError::SignatureVerificationFailed)
        ));

        // a digest of the wrong length is refused before anything is signed or checked, and
        // `_out` leaves nothing stale in the buffer
        let short = &ph[..ph.len() - 1];
        assert!(matches!(
            sk.sign_ph(short, no_ctx::<A>(), &mut rng),
            Err(SignatureError::LengthError(_))
        ));
        let mut out = [0xA5u8; SIG_LEN];
        assert!(matches!(
            sk.sign_ph_out(short, no_ctx::<A>(), &mut rng, &mut out),
            Err(SignatureError::LengthError(_))
        ));
        assert_eq!(out, [0u8; SIG_LEN]);
        assert!(matches!(
            pk.verify_ph(short, any_ctx::<A>(), &sig),
            Err(SignatureError::LengthError(_))
        ));

        Self::check_corrupted_ph_signatures::<A, PK, SIG_LEN>(
            &pk,
            &ph,
            &sig,
            run_full_bitflipping_tests,
        );
    }

    /// Every member of [`DeterministicPreHashSigningKey`] and [`PreHashVerifyingKey`], against
    /// the streaming and one-shot roles of the same keys.
    pub fn test_deterministic_ph_signature<
        A: PreHashAlgorithm,
        PK: PreHashVerifyingKey<A, SIG_LEN>,
        SK: DeterministicPreHashSigningKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
        run_full_bitflipping_tests: bool,
    ) where
        A::Hash: CollisionResistantHash,
        A::Context<'static>: TestContext,
    {
        let (pk, sk) = keygen().unwrap();
        let ph = A::Hash::hash(DUMMY_SEED);

        // the one-shot over the digest, the one-shot over the message and the streaming signer
        // agree
        let sig = sk.sign_ph_deterministic(&ph, any_ctx::<A>()).unwrap();
        assert_eq!(sig, sk.sign_ph_deterministic(&ph, any_ctx::<A>()).unwrap());
        assert_eq!(sig, sk.sign_deterministic(DUMMY_SEED, any_ctx::<A>()).unwrap());
        let mut signer = sk.create_signer_deterministic(any_ctx::<A>()).unwrap();
        // A deterministic variant may name how it picks its nonce (`ECDetDSA-P256` for RFC 6979
        // under the `ECDSAP256` marker), so only the strength is pinned to the marker here.
        assert!(!signer.alg_name().is_empty());
        assert_eq!(signer.max_security_strength(), A::MAX_SECURITY_STRENGTH);
        for chunk in DUMMY_SEED.chunks(100) {
            signer.do_update(chunk);
        }
        assert_eq!(signer.do_final().unwrap(), sig);

        let mut out = [0u8; SIG_LEN];
        assert_eq!(sk.sign_ph_deterministic_out(&ph, any_ctx::<A>(), &mut out).unwrap(), SIG_LEN);
        assert_eq!(out, sig);

        // verifies over the digest and over the message
        pk.verify_ph(&ph, any_ctx::<A>(), &sig).unwrap();
        let mut verifier = pk.create_verifier(any_ctx::<A>()).unwrap();
        verifier.do_update(DUMMY_SEED);
        verifier.do_verify_final(&sig).unwrap();

        assert!(matches!(
            pk.verify(MSG, any_ctx::<A>(), &sig),
            Err(SignatureError::SignatureVerificationFailed)
        ));
        let short = &ph[..ph.len() - 1];
        assert!(matches!(
            sk.sign_ph_deterministic(short, no_ctx::<A>()),
            Err(SignatureError::LengthError(_))
        ));
        let mut out = [0xA5u8; SIG_LEN];
        assert!(matches!(
            sk.sign_ph_deterministic_out(short, no_ctx::<A>(), &mut out),
            Err(SignatureError::LengthError(_))
        ));
        assert_eq!(out, [0u8; SIG_LEN]);
        assert!(matches!(
            pk.verify_ph(short, any_ctx::<A>(), &sig),
            Err(SignatureError::LengthError(_))
        ));

        Self::check_corrupted_ph_signatures::<A, PK, SIG_LEN>(
            &pk,
            &ph,
            &sig,
            run_full_bitflipping_tests,
        );
    }

    /// A corrupted signature fails: a spot check, and optionally every single-bit flip.
    fn check_corrupted_signatures<
        A: SignatureAlgorithm,
        PK: OneShotVerifyingKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        pk: &PK,
        msg: &[u8],
        sig: &[u8; SIG_LEN],
        every_bit: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        let flips: &mut dyn Iterator<Item = (usize, u8)> = if every_bit {
            &mut (0..SIG_LEN).flat_map(|i| (0..8).map(move |j| (i, 1u8 << j)))
        } else {
            &mut core::iter::once((8, 0x0Fu8))
        };
        for (i, mask) in flips {
            let mut bad = *sig;
            bad[i] ^= mask;
            assert!(
                matches!(
                    pk.verify(msg, no_ctx::<A>(), &bad),
                    Err(SignatureError::SignatureVerificationFailed)
                ),
                "byte {i} xor {mask:#x} must not verify"
            );
        }
    }

    /// As [`check_corrupted_signatures`](Self::check_corrupted_signatures), through `verify_ph`.
    fn check_corrupted_ph_signatures<
        A: PreHashAlgorithm,
        PK: PreHashVerifyingKey<A, SIG_LEN>,
        const SIG_LEN: usize,
    >(
        pk: &PK,
        ph: &[u8],
        sig: &[u8; SIG_LEN],
        every_bit: bool,
    ) where
        A::Context<'static>: TestContext,
    {
        let flips: &mut dyn Iterator<Item = (usize, u8)> = if every_bit {
            &mut (0..SIG_LEN).flat_map(|i| (0..8).map(move |j| (i, 1u8 << j)))
        } else {
            &mut core::iter::once((8, 0x0Fu8))
        };
        for (i, mask) in flips {
            let mut bad = *sig;
            bad[i] ^= mask;
            assert!(
                matches!(
                    pk.verify_ph(ph, any_ctx::<A>(), &bad),
                    Err(SignatureError::SignatureVerificationFailed)
                ),
                "byte {i} xor {mask:#x} must not verify"
            );
        }
    }
}

/// Instance of the test framework.
pub struct TestFrameworkSignatureKeys {}

impl Default for TestFrameworkSignatureKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl TestFrameworkSignatureKeys {
    /// The suite with its default settings.
    pub fn new() -> Self {
        Self {}
    }

    /// Since key generation is not part of any signature trait, the caller supplies a
    /// `keygen` function pointer (the key type's `generate`).
    pub fn test_keys<
        PK: PublicKey<PK_LEN>,
        SK: PrivateKey<SK_LEN>,
        const PK_LEN: usize,
        const SK_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
    ) {
        self.test_boundary_conditions::<PK, SK, PK_LEN, SK_LEN>(keygen);
    }

    /// Tests the correct behaviour on buffers too large / too small.
    fn test_boundary_conditions<
        PK: PublicKey<PK_LEN>,
        SK: PrivateKey<SK_LEN>,
        const PK_LEN: usize,
        const SK_LEN: usize,
    >(
        &self,
        keygen: fn() -> Result<(PK, SK), SignatureError>,
    ) {
        let (pk, sk) = keygen().unwrap();
        crate::key_pair::check_private_key_debug(&sk, &keygen().unwrap().1);

        let pk_bytes = pk.encode();
        assert_eq!(pk_bytes.len(), PK_LEN);
        // too short
        match PK::from_bytes(&pk_bytes[..PK_LEN - 1]) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Should have failed"),
        }
        // too long
        let mut bytes_too_long: Vec<u8> = Vec::with_capacity(PK_LEN + 1);
        bytes_too_long.append(&mut Vec::from(&pk_bytes[..PK_LEN]));
        bytes_too_long.push(0xFF);
        match PK::from_bytes(&bytes_too_long) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Should have failed"),
        }

        let sk_bytes = sk.encode();
        assert_eq!(sk_bytes.len(), SK_LEN);
        // too short
        match SK::from_bytes(&sk_bytes[..SK_LEN - 1]) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Should have failed"),
        }
        // too long
        let mut bytes_too_long: Vec<u8> = Vec::with_capacity(SK_LEN + 1);
        bytes_too_long.append(&mut Vec::from(&sk_bytes[..SK_LEN]));
        bytes_too_long.push(0xFF);
        match SK::from_bytes(&bytes_too_long) {
            Err(KeyDecodingError(_)) => { /* good */ }
            _ => panic!("Should have failed"),
        }
    }
}
