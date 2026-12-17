//! Key objects for digital signatures: how a signer or verifier is made, and the one-shots over
//! them.
//!
//! A signature key names one algorithm: `A` in [`SigningKey<A, SIG_LEN>`] is a
//! [`SignatureAlgorithm`] marker that carries the metadata and holds no state, and a key type
//! implements a role for one `A`. Where one key encoding serves a second algorithm (ECDSA under
//! another hash, Ed25519ph, HashML-DSA), the second is a key of its own, reached from the first
//! by a conversion: `with_hash`, or `as_prehash`, which borrows. The worker traits in
//! [`crate::traits`], [`SignatureSigner`] and [`SignatureVerifier`], describe only an object
//! that already exists.
//!
//! Three pairs of role traits:
//!
//! * [`SigningKey`] / [`VerifyingKey`]: the algorithm draws randomness per signature (hedged
//!   ML-DSA, ECDSA, RSASSA-PSS), so `create_signer` takes an RNG.
//! * [`DeterministicSigningKey`]: the algorithm draws nothing (RFC 6979 ECDSA, RSASSA-PKCS1-v1_5),
//!   so no method of it takes an RNG. A key may implement both traits, for the two ways its
//!   algorithm signs; the constructors have different names so the calls never clash.
//! * [`PreHashSigningKey`] / [`DeterministicPreHashSigningKey`] / [`PreHashVerifyingKey`]: the
//!   key of a [`PreHashAlgorithm`] (HashML-DSA) also takes a digest the caller made, with the
//!   hash the algorithm names. The streaming roles of such a key hash the message themselves.
//!   The signing two take only a [`CollisionResistantHash`]; verifying takes any.
//!
//! The one-shots over a whole message are roles of their own, which name no worker:
//! [`OneShotSigningKey`], [`DeterministicOneShotSigningKey`] and [`OneShotVerifyingKey`]. Each
//! is a supertrait of the streaming role, so every key that streams has it, and a scheme that
//! cannot take its message in pieces implements it alone: `K: OneShotVerifyingKey<A, N>` is the
//! bound for any verifying key with the whole message in hand. Where such a scheme can still
//! verify in pieces once it has the signature, its key is a [`SignatureFirstVerifyingKey`].
//!
//! An algorithm whose signatures vary in length (one that carries a DER `Ecdsa-Sig-Value`) has
//! no `SIG_LEN` to sign into, and its key signs through [`VariableLengthSigningKey`] and
//! [`VariableLengthOneShotSigningKey`] instead: the same roles over the greatest length a
//! signature has, writing into an array of that length and returning how much of it is the
//! signature. A key whose signatures do have one length may implement both sets, with a
//! worker type for each, for code that is generic over either. Verifying has one set: a
//! signature is verified from a slice, and the `SIG_LEN` of such a key's verifying role is
//! that greatest length.
//!
//! ```text
//! let mut signer = sk.create_signer(b"ctx", &mut rng)?;         // SigningKey<MLDSA44, _>
//! signer.do_update(msg);
//! let sig = signer.do_final()?;
//! pk.verify(msg, b"ctx", &sig)?;                          // OneShotVerifyingKey<MLDSA44, _>
//!
//! let sk_ph = sk.as_prehash::<SHA512>();                        // a HashML-DSA key
//! let sig = sk_ph.sign_ph(&digest, b"", &mut rng)?;             // PreHashSigningKey
//! ```
//!
//! Nothing here instantiates a DRBG for the caller: a method that draws randomness takes
//! `&mut dyn RNG`.
//!
//! # The `ctx` argument
//!
//! Every constructor and one-shot takes the algorithm's [`SignatureAlgorithm::Context`], after
//! the message and before the RNG, so that what an algorithm accepts there is its type and not
//! a run-time check:
//!
//! * `()` for an algorithm with no context input (ECDSA, RSA, Ed25519): `sk.sign(msg, (), rng)`.
//! * `&[u8]` for a context string (ML-DSA, Ed448, the pre-hash forms), the empty string where
//!   the application has none. It binds the signature to something the application knows out of
//!   band -- "email" against "pdf", a protocol name -- so that a signature lifted out of its
//!   intended use fails to verify. It should be a value the application knows by construction,
//!   never one read off the wire. FIPS 204 and RFC 8032 limit it to 255 bytes, which a
//!   constructor reports as [`SignatureError::LengthError`].
//! * A type of the algorithm's own where the input is required and is not a context: SM2's
//!   signer identity.

use crate::errors::SignatureError;
use crate::traits::{
    Algorithm, AlgorithmOID, CollisionResistantHash, FinishToken, HashAlgParams, HashOneShot, RNG,
    SignatureFirstVerifier, SignatureSigner, SignatureVerifier, VariableLengthSignatureSigner,
    zero_on_error,
};

/// Marker for one signature algorithm, hash included: ML-DSA-44, ECDSA over P-256 with SHA-256,
/// HashML-DSA-44 with SHA-512, RSASSA-PSS. It carries the metadata through [`Algorithm`] and
/// holds no state; the role traits take it as a type parameter, and a key type implements a role
/// for one marker.
pub trait SignatureAlgorithm: Algorithm {
    /// What a signature of this algorithm is bound to beyond the key and the message; see
    /// [the `ctx` argument](self#the-ctx-argument). `()` for an algorithm that has no such
    /// input, `&[u8]` for a context string, a type of the algorithm's own for anything else.
    type Context<'c>: Copy;
}

/// A hash that can pre-hash a message for a signature: buildable from nothing, with its lengths
/// and its OID, which the algorithms that bind the hash's identity into the signature (HashML-DSA,
/// PKCS#1 v1.5) need. Implemented for every hash that has the three.
pub trait PreHash: HashOneShot + HashAlgParams + AlgorithmOID {}

impl<H: HashOneShot + HashAlgParams + AlgorithmOID> PreHash for H {}

/// Whether a signature scheme that requires its pre-hash to be at least as strong as its
/// parameter set (HashML-DSA, FIPS 204 Section 5.4) holds a hash type to that. Carried by
/// [`HashAlgParams::PRE_HASH_STRENGTH_RULE`], which every hash function leaves at
/// [`ENFORCED`](Self::ENFORCED).
///
/// The waived value says nothing about the hash and changes nothing a hash computes or reports:
/// [`Algorithm::MAX_SECURITY_STRENGTH`] stays the hash's own, so only a scheme that asks
/// [`is_waived`](Self::is_waived) behaves differently. The value originates
/// only from [`crate::hazmat::waive_pre_hash_strength_rule`]:
///
/// ```compile_fail
/// let rule = bouncycastle_core::signature_key::PreHashStrengthRule { waived: true };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreHashStrengthRule {
    waived: bool,
}

impl PreHashStrengthRule {
    /// The rule applies: a scheme refuses the hash where it is weaker than the parameter set.
    pub const ENFORCED: Self = Self { waived: false };

    /// For [`crate::hazmat::waive_pre_hash_strength_rule`].
    pub(crate) const WAIVED: Self = Self { waived: true };

    /// Whether the type opts out of the rule, so that the scheme accepts it at any strength.
    pub const fn is_waived(&self) -> bool {
        self.waived
    }
}

/// A key that signs with an algorithm that draws randomness for each signature, taking the
/// message as it arrives.
///
/// The signer is the algorithm's ordinary worker; this trait adds where it comes from. The
/// one-shots are the supertrait's.
pub trait SigningKey<A: SignatureAlgorithm, const SIG_LEN: usize>:
    OneShotSigningKey<A, SIG_LEN>
{
    /// The streaming signer this key produces, borrowing the key for `'k`.
    type Signer<'k>: SignatureSigner<SIG_LEN>
    where
        Self: 'k;

    /// Begins a signature, drawing from `rng` whatever the algorithm needs up front: ML-DSA's
    /// `rnd`, ECDSA's `k`, PSS's salt.
    ///
    /// # Errors
    /// [`SignatureError::RNGError`] if the draw fails; [`SignatureError::LengthError`] if `ctx`
    /// is longer than the algorithm allows.
    fn create_signer<'k>(
        &'k self,
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError>;
}

/// A key that signs a whole message with an algorithm that draws randomness for each signature:
/// the role every such key implements, and the only signing role of a scheme that cannot take its
/// message in pieces.
///
/// It is a supertrait of [`SigningKey`]: a key that streams implements it over its own signer
/// with [`sign_out_with_signer`], and its one-shots return the same bytes as streaming the
/// message by hand.
pub trait OneShotSigningKey<A: SignatureAlgorithm, const SIG_LEN: usize> {
    /// Signs `msg` into `output`, which is zeroized first; returns the number of bytes written,
    /// always `SIG_LEN`.
    ///
    /// # Errors
    /// [`SignatureError::RNGError`] if a draw from `rng` fails, which every hedged algorithm
    /// makes; [`SignatureError::LengthError`] if `ctx` is longer than the algorithm allows;
    /// [`SignatureError::RejectionLimitExceeded`] for an algorithm that bounds its rejection
    /// loop, and whatever else the algorithm's signing step can fail with.
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>;

    /// The signature of `msg`.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out).
    fn sign(
        &self,
        msg: &[u8],
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
    ) -> Result<[u8; SIG_LEN], SignatureError> {
        let mut out = [0u8; SIG_LEN];
        self.sign_out(msg, ctx, rng, &mut out)?;
        Ok(out)
    }
}

/// A key that signs with an algorithm that draws nothing per signature: the same signature for
/// the same key, message and context every time. No method takes an RNG. The one-shots are the
/// supertrait's.
pub trait DeterministicSigningKey<A: SignatureAlgorithm, const SIG_LEN: usize>:
    DeterministicOneShotSigningKey<A, SIG_LEN>
{
    /// The streaming signer this key produces, borrowing the key for `'k`.
    type Signer<'k>: SignatureSigner<SIG_LEN>
    where
        Self: 'k;

    /// Begins a signature.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ctx` is longer than the algorithm allows.
    fn create_signer_deterministic<'k>(
        &'k self,
        ctx: A::Context<'_>,
    ) -> Result<Self::Signer<'k>, SignatureError>;
}

/// The deterministic form of [`OneShotSigningKey`]: a key that signs a whole message and draws
/// nothing. It is a supertrait of [`DeterministicSigningKey`]: a key that streams implements it
/// over its own signer with [`sign_out_with_signer`].
pub trait DeterministicOneShotSigningKey<A: SignatureAlgorithm, const SIG_LEN: usize> {
    /// Signs `msg` into `output`, which is zeroized first; returns the number of bytes written,
    /// always `SIG_LEN`.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ctx` is longer than the algorithm allows, and whatever
    /// the algorithm's signing step can fail with.
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: A::Context<'_>,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>;

    /// The signature of `msg`.
    ///
    /// # Errors
    /// As [`sign_deterministic_out`](Self::sign_deterministic_out).
    fn sign_deterministic(
        &self,
        msg: &[u8],
        ctx: A::Context<'_>,
    ) -> Result<[u8; SIG_LEN], SignatureError> {
        let mut out = [0u8; SIG_LEN];
        self.sign_deterministic_out(msg, ctx, &mut out)?;
        Ok(out)
    }
}

/// A key that verifies signatures made with `A`, over a message taken as it arrives. A key may
/// implement this and no signing trait, which is what a public key is. The one-shot is the
/// supertrait's.
pub trait VerifyingKey<A: SignatureAlgorithm, const SIG_LEN: usize>:
    OneShotVerifyingKey<A, SIG_LEN>
{
    /// The streaming verifier this key produces, borrowing the key for `'k`.
    type Verifier<'k>: SignatureVerifier
    where
        Self: 'k;

    /// Begins a verification.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ctx` is longer than the algorithm allows.
    fn create_verifier<'k>(
        &'k self,
        ctx: A::Context<'_>,
    ) -> Result<Self::Verifier<'k>, SignatureError>;
}

/// A key that verifies a signature made with `A` it is given before the message, which is then
/// taken as it arrives: the streaming role of a scheme that needs the signature before it can
/// read the message, and so has no [`VerifyingKey`].
pub trait SignatureFirstVerifyingKey<A: SignatureAlgorithm, const SIG_LEN: usize>:
    OneShotVerifyingKey<A, SIG_LEN>
{
    /// The streaming verifier this key produces, borrowing the key and the signature for `'k`.
    type SignatureFirstVerifier<'k>: SignatureFirstVerifier
    where
        Self: 'k;

    /// Begins a verification of `sig`.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `sig` is not `SIG_LEN` bytes or `ctx` is longer than
    /// the algorithm allows.
    fn create_verifier_for<'k>(
        &'k self,
        sig: &'k [u8],
        ctx: A::Context<'_>,
    ) -> Result<Self::SignatureFirstVerifier<'k>, SignatureError>;
}

/// A key that verifies a signature made with `A` over a whole message: the role every verifying
/// key implements, and the only one of a scheme that needs the signature before it can read the
/// message. It is a supertrait of [`VerifyingKey`]: a key that streams implements it over its
/// own verifier with [`verify_with_verifier`].
pub trait OneShotVerifyingKey<A: SignatureAlgorithm, const SIG_LEN: usize> {
    /// Checks `sig` over `msg`.
    ///
    /// # Errors
    /// [`SignatureError::SignatureVerificationFailed`] if the signature does not verify;
    /// [`SignatureError::LengthError`] if `sig` is not `SIG_LEN` bytes or `ctx` is longer than
    /// the algorithm allows. Where the algorithm's signatures vary in length, `SIG_LEN` is the
    /// greatest of them and only a longer `sig` is the `LengthError`; one that is not a
    /// signature's encoding is an error of the algorithm's.
    fn verify(&self, msg: &[u8], ctx: A::Context<'_>, sig: &[u8]) -> Result<(), SignatureError>;
}

/// A key that signs with an algorithm that draws randomness for each signature and whose
/// signatures vary in length, taking the message as it arrives: [`SigningKey`] over the
/// greatest length a signature has. The one-shot is the supertrait's.
pub trait VariableLengthSigningKey<A: SignatureAlgorithm, const MAX_SIG_LEN: usize>:
    VariableLengthOneShotSigningKey<A, MAX_SIG_LEN>
{
    /// The streaming signer this key produces, borrowing the key for `'k`.
    type VariableLengthSigner<'k>: VariableLengthSignatureSigner<MAX_SIG_LEN>
    where
        Self: 'k;

    /// Begins a signature, drawing from `rng` whatever the algorithm needs up front.
    ///
    /// # Errors
    /// As [`SigningKey::create_signer`].
    fn create_variable_length_signer<'k>(
        &'k self,
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Self::VariableLengthSigner<'k>, SignatureError>;
}

/// A key that signs a whole message with an algorithm that draws randomness for each signature
/// and whose signatures vary in length: [`OneShotSigningKey`] over the greatest length a
/// signature has.
///
/// It is a supertrait of [`VariableLengthSigningKey`]: a key that streams implements it over
/// its own signer with [`sign_variable_length_out_with_signer`]. A key whose signatures all
/// have `MAX_SIG_LEN` bytes may implement it beside [`OneShotSigningKey`], and then returns
/// `MAX_SIG_LEN` every time.
pub trait VariableLengthOneShotSigningKey<A: SignatureAlgorithm, const MAX_SIG_LEN: usize> {
    /// Signs `msg` into the front of `output`, which is zeroized first, and returns the
    /// signature's length, at most `MAX_SIG_LEN`. The signature is those bytes alone: what
    /// follows them in `output` is zero and is not to be stored, sent or verified with it.
    ///
    /// # Errors
    /// As [`OneShotSigningKey::sign_out`]. `output` is zero afterwards.
    fn sign_variable_length_out(
        &self,
        msg: &[u8],
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
        output: &mut [u8; MAX_SIG_LEN],
    ) -> Result<usize, SignatureError>;
}

/// Signs `msg` through `signer` into the front of `output`: the body of
/// [`VariableLengthOneShotSigningKey::sign_variable_length_out`] for a key with a streaming
/// signer, which passes the result of its `create_variable_length_signer` straight in. The
/// signer must be one nothing has been fed to. Returns the signature's length.
///
/// `output` is zeroized before anything else and after an error, so it is zero on every one.
///
/// # Errors
/// The error in `signer`, or that of the signer's final.
pub fn sign_variable_length_out_with_signer<S, const MAX_SIG_LEN: usize>(
    signer: Result<S, SignatureError>,
    msg: &[u8],
    output: &mut [u8; MAX_SIG_LEN],
) -> Result<usize, SignatureError>
where
    S: VariableLengthSignatureSigner<MAX_SIG_LEN>,
{
    output.fill(0);
    let mut signer = signer?;
    signer.do_update(msg);
    let result = signer.finish_signature_into(&FinishToken::new(), output);
    zero_on_error(output, result)
}

/// Signs `msg` through `signer` into `output`: the body of [`OneShotSigningKey::sign_out`] and
/// [`DeterministicOneShotSigningKey::sign_deterministic_out`] for a key with a streaming signer,
/// which passes the result of its `create_signer` or `create_signer_deterministic` straight in.
/// The signer must be one nothing has been fed to. Returns the number of bytes written, always
/// `SIG_LEN`.
///
/// `output` is zeroized before anything else, so it holds zeros when `signer` is an error; after
/// an error from the signer's final it holds what that final left.
///
/// # Errors
/// The error in `signer`, or that of the signer's final.
pub fn sign_out_with_signer<S: SignatureSigner<SIG_LEN>, const SIG_LEN: usize>(
    signer: Result<S, SignatureError>,
    msg: &[u8],
    output: &mut [u8; SIG_LEN],
) -> Result<usize, SignatureError> {
    output.fill(0);
    let mut signer = signer?;
    signer.do_update(msg);
    signer.finish_signature_into(&FinishToken::new(), output)
}

/// Checks `sig` over `msg` through `verifier`: the body of [`OneShotVerifyingKey::verify`] for a
/// key with a streaming verifier. The verifier must be one nothing has been fed to.
///
/// # Errors
/// Those of the verifier's final: [`SignatureError::SignatureVerificationFailed`] if the
/// signature does not verify, [`SignatureError::LengthError`] if `sig` is not the algorithm's
/// signature length.
pub fn verify_with_verifier<V: SignatureVerifier>(
    mut verifier: V,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), SignatureError> {
    verifier.do_update(msg);
    verifier.finish_signature_verify(&FinishToken::new(), sig)
}

/// A signature algorithm that signs a digest of the message, made with a hash the algorithm
/// names: HashML-DSA with SHA-512 (FIPS 204 Section 5.4). The hash is part of the algorithm, so
/// the marker carries it, and the keys of the algorithm take a digest made with no other.
pub trait PreHashAlgorithm: SignatureAlgorithm {
    /// The hash a digest handed to a key of this algorithm was made with.
    type Hash: PreHash;
}

/// A [`SigningKey`] that also signs a digest of the message the caller already has: the key of
/// a [`PreHashAlgorithm`], for a message hashed before the key is at hand or on another machine.
///
/// The digest is one made with `A::Hash`. The signer the supertrait hands out takes the digest
/// itself as the message streams in, and gives the signature
/// [`sign_ph_out`](Self::sign_ph_out) gives over the same digest.
///
/// Signing requires the algorithm's hash to be a [`CollisionResistantHash`];
/// [`PreHashVerifyingKey`] does not, so what was signed over a hash without the marker can still
/// be verified. Code that names this trait over a hash it knows nothing of does not compile:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::signature_key::{PreHash, PreHashAlgorithm, PreHashSigningKey};
/// use bouncycastle_core::traits::RNG;
///
/// fn sign<A, K, H, const N: usize>(key: &K, rng: &mut dyn RNG, ph: &[u8], ctx: A::Context<'_>)
/// where
///     H: PreHash,
///     A: PreHashAlgorithm<Hash = H>,
///     K: PreHashSigningKey<A, N>,
/// {
///     let _ = key.sign_ph(ph, ctx, rng);
/// }
/// ```
///
/// and does once the hash carries the marker, which verifying never asks for:
///
/// ```
/// use bouncycastle_core::signature_key::{
///     PreHash, PreHashAlgorithm, PreHashSigningKey, PreHashVerifyingKey,
/// };
/// use bouncycastle_core::traits::{CollisionResistantHash, RNG};
///
/// fn sign<A, K, H, const N: usize>(key: &K, rng: &mut dyn RNG, ph: &[u8], ctx: A::Context<'_>)
/// where
///     H: PreHash + CollisionResistantHash,
///     A: PreHashAlgorithm<Hash = H>,
///     K: PreHashSigningKey<A, N>,
/// {
///     let _ = key.sign_ph(ph, ctx, rng);
/// }
///
/// fn verify<A, K, H, const N: usize>(key: &K, ph: &[u8], sig: &[u8], ctx: A::Context<'_>)
/// where
///     H: PreHash,
///     A: PreHashAlgorithm<Hash = H>,
///     K: PreHashVerifyingKey<A, N>,
/// {
///     let _ = key.verify_ph(ph, ctx, sig);
/// }
/// ```
pub trait PreHashSigningKey<A: PreHashAlgorithm, const SIG_LEN: usize>:
    SigningKey<A, SIG_LEN>
where
    A::Hash: CollisionResistantHash,
{
    /// Signs `ph`, the `A::Hash` digest of the message, into `output`, which is zeroized first;
    /// returns the number of bytes written, always `SIG_LEN`.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ph` is not the hash's output length; otherwise as
    /// [`SigningKey::create_signer`], which includes [`SignatureError::PreHashTooWeak`] for a key
    /// whose algorithm does not accept its hash.
    fn sign_ph_out(
        &self,
        ph: &[u8],
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>;

    /// The signature of `ph`, the `A::Hash` digest of the message.
    ///
    /// # Errors
    /// As [`sign_ph_out`](Self::sign_ph_out).
    fn sign_ph(
        &self,
        ph: &[u8],
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
    ) -> Result<[u8; SIG_LEN], SignatureError> {
        let mut out = [0u8; SIG_LEN];
        self.sign_ph_out(ph, ctx, rng, &mut out)?;
        Ok(out)
    }
}

/// The pre-hash form of [`DeterministicSigningKey`]; see [`PreHashSigningKey`] for the shape and
/// for the [`CollisionResistantHash`] it requires of the algorithm's hash.
pub trait DeterministicPreHashSigningKey<A: PreHashAlgorithm, const SIG_LEN: usize>:
    DeterministicSigningKey<A, SIG_LEN>
where
    A::Hash: CollisionResistantHash,
{
    /// Signs `ph`, the `A::Hash` digest of the message, into `output`, which is zeroized first;
    /// returns the number of bytes written, always `SIG_LEN`.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ph` is not the hash's output length; otherwise as
    /// [`DeterministicSigningKey::create_signer_deterministic`].
    fn sign_ph_deterministic_out(
        &self,
        ph: &[u8],
        ctx: A::Context<'_>,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError>;

    /// The signature of `ph`, the `A::Hash` digest of the message.
    ///
    /// # Errors
    /// As [`sign_ph_deterministic_out`](Self::sign_ph_deterministic_out).
    fn sign_ph_deterministic(
        &self,
        ph: &[u8],
        ctx: A::Context<'_>,
    ) -> Result<[u8; SIG_LEN], SignatureError> {
        let mut out = [0u8; SIG_LEN];
        self.sign_ph_deterministic_out(ph, ctx, &mut out)?;
        Ok(out)
    }
}

/// A [`VerifyingKey`] that also verifies over a digest of the message the caller already has;
/// the counterpart of [`PreHashSigningKey`]. The algorithm's hash need not be a
/// [`CollisionResistantHash`].
pub trait PreHashVerifyingKey<A: PreHashAlgorithm, const SIG_LEN: usize>:
    VerifyingKey<A, SIG_LEN>
{
    /// Checks `sig` over `ph`, the `A::Hash` digest of the message.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ph` is not the hash's output length or `sig` is not
    /// `SIG_LEN` bytes; [`SignatureError::SignatureVerificationFailed`] if the signature does not
    /// verify; otherwise as [`VerifyingKey::create_verifier`].
    fn verify_ph(&self, ph: &[u8], ctx: A::Context<'_>, sig: &[u8]) -> Result<(), SignatureError>;
}
