//! RFC 10073 Section 3's signature combiner: Composite-ML-DSA.Sign (Section 3.2), .Verify
//! (Section 3.3), and their pre-hash forms Sign_ph (Section 10.5) and the verifying twin, over
//! the components of `engine`; and the `core` signature roles of the keys, through it.

use crate::mldsa_composite::engine::{MAX_PH_LEN, MLDSAComponent, PreHashFunction, TradComponent};
use crate::mldsa_composite::{
    CompositeMLDSA, CompositeMLDSAPrivateKey, CompositeMLDSAPublicKey, CompositeMaxSignatureLen,
    CompositeSignatureLen,
};
use crate::service_gate;
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    OneShotSigningKey, OneShotVerifyingKey, SigningKey, VariableLengthOneShotSigningKey,
    VariableLengthSigningKey, VerifyingKey, sign_out_with_signer,
    sign_variable_length_out_with_signer, verify_with_verifier,
};
use bouncycastle_core::traits::{
    Algorithm, FinishToken, RNG, SignatureSigner, SignatureVerifier, VariableLengthSignatureSigner,
};

/// RFC 10073 Section 2.2's Prefix, "the byte encoding of the ASCII string
/// "CompositeAlgorithmSignatures2025"", which in hex is
/// `436F6D706F73697465416C676F726974686D5369676E61747572657332303235`. Every message
/// representative M' starts with it; Section 9.4 suggests a traditional verifier refuse a
/// message that does, so that a component lifted out of a composite signature is not accepted
/// on its own.
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// The longest application context string: "ctx has a maximum length of 255 bytes" (Section
/// 2.2), its length being one octet of M'.
pub const MAX_CTX_LEN: usize = 255;

/// The longest label of the 18 algorithms (`COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512`), for M''s
/// buffer; each algorithm's is checked against it where its M' is built.
const MAX_LABEL_LEN: usize = 37;

/// The longest message representative.
const MAX_M_PRIME_LEN: usize = PREFIX.len() + MAX_LABEL_LEN + 1 + MAX_CTX_LEN + MAX_PH_LEN;
// Its size is the signer's and the verifier's (Section 3.2's 32-octet Prefix, a 37-octet label,
// len(ctx), 255 octets of ctx and a 64-octet PH), so it is pinned.
const _: () = assert!(MAX_M_PRIME_LEN == 389);

/// The application context, checked: Section 3.2 step 1 and Section 3.3 step 1, "If len(ctx) >
/// 255: return error". Copied, so that a signer or verifier does not borrow the caller's.
#[derive(Clone)]
struct Ctx {
    buf: [u8; MAX_CTX_LEN],
    len: u8,
}

impl Ctx {
    fn new(ctx: &[u8]) -> Result<Self, SignatureError> {
        let len = u8::try_from(ctx.len())
            .map_err(|_| SignatureError::LengthError("ctx is longer than 255 bytes"))?;
        let mut buf = [0u8; MAX_CTX_LEN];
        buf[..ctx.len()].copy_from_slice(ctx);
        Ok(Self { buf, len })
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

/// The message representative of Section 3.2 step 2 and Section 3.3 step 3, which both
/// components sign and verify:
///
/// ```text
/// M' :=  Prefix || Label || len(ctx) || ctx || PH( M )
/// ```
///
/// "As in FIPS 204, len(ctx) is encoded as a single unsigned byte."
struct MessageRepresentative {
    buf: [u8; MAX_M_PRIME_LEN],
    len: usize,
}

impl MessageRepresentative {
    /// M' for the algorithm `A`, the context `ctx` and `ph`, the `A::PH_LEN`-byte PH( M ).
    fn new<A: CompositeMLDSA>(ctx: &Ctx, ph: &[u8]) -> Self {
        const { assert!(A::LABEL.len() <= MAX_LABEL_LEN) };
        debug_assert_eq!(ph.len(), A::PH_LEN);
        let mut buf = [0u8; MAX_M_PRIME_LEN];
        let mut len = 0;
        for part in [PREFIX.as_slice(), A::LABEL, &[ctx.len], ctx.as_slice(), ph] {
            buf[len..len + part.len()].copy_from_slice(part);
            len += part.len();
        }
        Self { buf, len }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// `ph`, a digest the caller made, checked to be PH's length and held where M' is built from.
fn caller_ph<A: CompositeMLDSA>(ph: &[u8]) -> Result<[u8; MAX_PH_LEN], SignatureError> {
    if ph.len() != A::PH_LEN {
        return Err(SignatureError::LengthError("ph is not the length of PH's output"));
    }
    let mut buf = [0u8; MAX_PH_LEN];
    buf[..ph.len()].copy_from_slice(ph);
    Ok(buf)
}

/// What [`CompositeMLDSAPrivateKey::sign_ph_out`] refuses before it draws any randomness: a
/// buffer that might not take the signature.
fn check_signature_room<A: CompositeMLDSA>(out: &[u8]) -> Result<(), SignatureError> {
    if out.len() < A::SIG_MAX_LEN {
        return Err(SignatureError::LengthError("output buffer is shorter than SIG_MAX_LEN"));
    }
    Ok(())
}

/// Section 3.2 steps 4 to 6 over `m_prime`, with component signers made under the key: both
/// signatures, then "s = SerializeSignatureValue(mldsaSig, tradSig)", which is `mldsaSig ||
/// tradSig` (Section 4.3), into `out`, at least `A::SIG_MAX_LEN` long. The signers are finished,
/// and `out` is left zero on an error, so that no component signature is handed out alone.
fn sign_m_prime<A: CompositeMLDSA>(
    mldsa: &mut <A::MLDSA as MLDSAComponent>::Signer<'_>,
    trad: &mut <A::Traditional as TradComponent>::Signer<'_>,
    token: &FinishToken,
    m_prime: &[u8],
    out: &mut [u8],
) -> Result<usize, SignatureError> {
    let (mldsa_out, trad_out) = out.split_at_mut(<A::MLDSA as MLDSAComponent>::SIG_LEN);
    // Step 4: "mldsaSig = ML-DSA.Sign( mldsaSK, M', mldsa_ctx=Label )" and "tradSig =
    // Trad.Sign( tradSK, M' )". The ML-DSA signer was made under the label.
    // Step 5: "If either ML-DSA.Sign() or Trad.Sign() returns an error, then this process MUST
    // return an error."
    let result = <A::MLDSA as MLDSAComponent>::finish_signer(mldsa, token, m_prime, mldsa_out)
        .and_then(|mldsa_len| {
            let trad_len =
                <A::Traditional as TradComponent>::finish_signer(trad, token, m_prime, trad_out)?;
            Ok(mldsa_len + trad_len)
        });
    if result.is_err() {
        out.fill(0);
    }
    result
}

/// Section 3.3 steps 2 and 4 over `m_prime`: `sig` split at the ML-DSA signature's length,
/// "mldsaSig = bytes[:SIG_LEN]" and "tradSig = bytes[SIG_LEN:]" (Section 4.3), and both
/// components checked. Step 2's "If Error during deserialization, output "Invalid signature""
/// is [`SignatureError::LengthError`] for a length no signature of the algorithm has (longer
/// than the longest, or for an RSA or EdDSA pairing, whose signatures have one length, any
/// other), as `core`'s verifying roles have it; every other failure of the signature, one too
/// short to split included, is "Invalid signature".
fn verify_m_prime<A: CompositeMLDSA>(
    pk: &CompositeMLDSAPublicKey<A>,
    m_prime: &[u8],
    sig: &[u8],
) -> Result<(), SignatureError> {
    let one_length = <A::Traditional as TradComponent>::SIG_LEN_IS_FIXED;
    if sig.len() > A::SIG_MAX_LEN || (one_length && sig.len() != A::SIG_MAX_LEN) {
        return Err(SignatureError::LengthError("not the length of a signature of the algorithm"));
    }
    let sig_len = <A::MLDSA as MLDSAComponent>::SIG_LEN;
    if sig.len() < sig_len {
        return Err(SignatureError::SignatureVerificationFailed);
    }
    let (mldsa_sig, trad_sig) = sig.split_at(sig_len);
    // Step 4: "if not ML-DSA.Verify( mldsaPK, M', mldsaSig, mldsa_ctx=Label ) then output
    // "Invalid signature""; likewise Trad.Verify. "The function fails early if the first
    // component fails to verify. This is okay since there are no timing attacks to consider as
    // no private keys are involved".
    <A::MLDSA as MLDSAComponent>::verify(&pk.mldsa, m_prime, A::LABEL, mldsa_sig)
        .map_err(invalid_signature)?;
    <A::Traditional as TradComponent>::verify(&pk.trad, m_prime, trad_sig)
        .map_err(invalid_signature)
}

/// A component verifier's error as the composite's: what it says of the signature it was given
/// is "Invalid signature", and anything else is reported as itself. A refusal of the FIPS 140-3
/// module is the one such case, `SelfTestNotPassed`. It is not named here: `bouncycastle-core` has
/// the variant with its own `fips` feature, which another crate can turn on without this one's.
fn invalid_signature(error: SignatureError) -> SignatureError {
    match error {
        SignatureError::SignatureVerificationFailed
        | SignatureError::LengthError(_)
        | SignatureError::DecodingError(_)
        | SignatureError::EncodingError(_)
        | SignatureError::GenericError(_) => SignatureError::SignatureVerificationFailed,
        other => other,
    }
}

/// A Composite ML-DSA signature in progress: RFC 10073 Section 3.2, PH( M ) computed as the
/// message streams in. It is the worker of the private key's [`VariableLengthSigningKey`] role,
/// borrows the key, and was made with the randomness both components need drawn. Not `Clone`:
/// a copy would sign twice with an ECDSA component's `k`.
pub struct CompositeMLDSASigner<'k, A: CompositeMLDSA> {
    ph: A::PH,
    ctx: Ctx,
    mldsa: <A::MLDSA as MLDSAComponent>::Signer<'k>,
    trad: <A::Traditional as TradComponent>::Signer<'k>,
}

impl<A: CompositeMLDSA> Algorithm for CompositeMLDSASigner<'_, A> {
    const ALG_NAME: &'static str = A::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = A::MAX_SECURITY_STRENGTH;
}

impl<'k, A: CompositeMLDSA> CompositeMLDSASigner<'k, A> {
    /// Section 3.2 under `ctx`, refused first if it is too long; then the component signers,
    /// made under `sk`, drawing from `rng`.
    fn new(
        sk: &'k CompositeMLDSAPrivateKey<A>,
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<Self, SignatureError> {
        service_gate::admit_signature()?;
        let ctx = Ctx::new(ctx)?;
        // Step 3's ML-DSA key is the one `sk` holds, expanded from its seed when the key was
        // made. ML-DSA signs M' under the label (step 4).
        let mldsa = <A::MLDSA as MLDSAComponent>::create_signer(&sk.mldsa, A::LABEL, rng)?;
        let trad = <A::Traditional as TradComponent>::create_signer(&sk.trad, rng)?;
        Ok(Self { ph: A::PH::default(), ctx, mldsa, trad })
    }

    /// The signature of the message absorbed, into the front of `out`, at least
    /// `A::SIG_MAX_LEN` long and zero; its length. `out` is left zero on an error.
    fn finish_into(
        &mut self,
        token: &FinishToken,
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        service_gate::check_signature()?;
        let mut digest = [0u8; MAX_PH_LEN];
        self.ph.finish(token, &mut digest);
        let m_prime = MessageRepresentative::new::<A>(&self.ctx, &digest[..A::PH_LEN]);
        sign_m_prime::<A>(&mut self.mldsa, &mut self.trad, token, m_prime.as_slice(), out)
    }
}

/// The signature at the front of `output`, of the length the final returns, at most
/// `A::SIG_MAX_LEN`: an ECDSA component's DER signature varies.
impl<A, const MAX_SIG_LEN: usize> VariableLengthSignatureSigner<MAX_SIG_LEN>
    for CompositeMLDSASigner<'_, A>
where
    A: CompositeMaxSignatureLen<MAX_SIG_LEN>,
{
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is in the error state.
    fn do_update(&mut self, msg_chunk: &[u8]) {
        service_gate::assert_operational(A::ALG_NAME);
        self.ph.update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; MAX_SIG_LEN],
    ) -> Result<usize, SignatureError> {
        const { assert!(MAX_SIG_LEN == A::SIG_MAX_LEN) };
        output.fill(0);
        self.finish_into(token, output)
    }
}

/// A Composite ML-DSA signature in progress for an algorithm whose signatures all have one
/// length, an RSA or EdDSA pairing ([`CompositeSignatureLen`]): [`CompositeMLDSASigner`] as the
/// worker of the private key's [`SigningKey`] role, finishing into an array of that length. Not
/// `Clone`, as that signer is not.
pub struct CompositeMLDSAFixedLengthSigner<'k, A: CompositeMLDSA>(CompositeMLDSASigner<'k, A>);

impl<A: CompositeMLDSA> Algorithm for CompositeMLDSAFixedLengthSigner<'_, A> {
    const ALG_NAME: &'static str = A::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = A::MAX_SECURITY_STRENGTH;
}

impl<A, const SIG_LEN: usize> SignatureSigner<SIG_LEN> for CompositeMLDSAFixedLengthSigner<'_, A>
where
    A: CompositeSignatureLen<SIG_LEN>,
{
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is in the error state.
    fn do_update(&mut self, msg_chunk: &[u8]) {
        service_gate::assert_operational(A::ALG_NAME);
        self.0.ph.update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        // An RSA or EdDSA signature fills its share, so the composite fills `output`.
        const {
            assert!(SIG_LEN == A::SIG_MAX_LEN);
            assert!(<A::Traditional as TradComponent>::SIG_LEN_IS_FIXED);
        };
        output.fill(0);
        self.0.finish_into(token, output)
    }
}

/// A Composite ML-DSA verification in progress: RFC 10073 Section 3.3, PH( M ) computed as the
/// message streams in. It is the worker of the public key's [`VerifyingKey`] role, and borrows
/// the key.
pub struct CompositeMLDSAVerifier<'k, A: CompositeMLDSA> {
    pk: &'k CompositeMLDSAPublicKey<A>,
    ph: A::PH,
    ctx: Ctx,
}

impl<A: CompositeMLDSA> Algorithm for CompositeMLDSAVerifier<'_, A> {
    const ALG_NAME: &'static str = A::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = A::MAX_SECURITY_STRENGTH;
}

/// Valid "if and only if all component signatures were successfully validated" (Section 3.3).
/// A signature of a length no signature of the algorithm has is a
/// [`SignatureError::LengthError`]; one that does not split into the two component signatures,
/// or does not verify, is a [`SignatureError::SignatureVerificationFailed`].
impl<A: CompositeMLDSA> SignatureVerifier for CompositeMLDSAVerifier<'_, A> {
    /// # Panics
    /// With the `fips` feature, if the FIPS 140-3 module is in the error state.
    fn do_update(&mut self, msg_chunk: &[u8]) {
        service_gate::assert_operational(A::ALG_NAME);
        self.ph.update(msg_chunk);
    }

    fn finish_signature_verify(
        &mut self,
        token: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        service_gate::check_signature()?;
        let mut digest = [0u8; MAX_PH_LEN];
        self.ph.finish(token, &mut digest);
        let m_prime = MessageRepresentative::new::<A>(&self.ctx, &digest[..A::PH_LEN]);
        verify_m_prime(self.pk, m_prime.as_slice(), sig)
    }
}

/// Composite-ML-DSA.Sign (RFC 10073 Section 3.2) under the application context `ctx`, empty
/// where the application has none, for every algorithm: the signature is at most
/// `A::SIG_MAX_LEN` bytes. The randomness the components
/// need, ML-DSA's `rnd` and ECDSA's `k` or RSASSA-PSS's salt, is drawn when the signer is made.
///
/// # Errors
/// [`SignatureError::LengthError`] if `ctx` is longer than [`MAX_CTX_LEN`], before anything is
/// drawn; [`SignatureError::RNGError`] if a draw fails, or, where the traditional component is
/// ECDSA, with `RNGError::SecurityStrengthInsufficientForAlgorithm` if `rng` offers less security
/// strength than the component's curve asks of the RNG that draws `k` (192 bits on P-384 and
/// brainpoolP384r1, 256 on P-521);
/// [`KeyMaterialError::ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)
/// for a key that was never filled; and a component's signing error. With the `fips` feature, ahead
/// of all of them, `SignatureError::SelfTestNotPassed` if the FIPS 140-3 module refuses.
impl<A, const MAX_SIG_LEN: usize> VariableLengthSigningKey<A, MAX_SIG_LEN>
    for CompositeMLDSAPrivateKey<A>
where
    A: CompositeMaxSignatureLen<MAX_SIG_LEN>,
{
    type VariableLengthSigner<'k>
        = CompositeMLDSASigner<'k, A>
    where
        Self: 'k;

    fn create_variable_length_signer<'k>(
        &'k self,
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
    ) -> Result<CompositeMLDSASigner<'k, A>, SignatureError> {
        CompositeMLDSASigner::new(self, ctx, rng)
    }
}

impl<A, const MAX_SIG_LEN: usize> VariableLengthOneShotSigningKey<A, MAX_SIG_LEN>
    for CompositeMLDSAPrivateKey<A>
where
    A: CompositeMaxSignatureLen<MAX_SIG_LEN>,
{
    fn sign_variable_length_out(
        &self,
        msg: &[u8],
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
        output: &mut [u8; MAX_SIG_LEN],
    ) -> Result<usize, SignatureError> {
        sign_variable_length_out_with_signer(CompositeMLDSASigner::new(self, ctx, rng), msg, output)
    }
}

/// Composite-ML-DSA.Sign for an algorithm whose signatures all have one length, an RSA or EdDSA
/// pairing ([`CompositeSignatureLen`]): the same signatures as the variable-length roles give,
/// each `SIG_LEN` bytes. The errors are theirs.
impl<A, const SIG_LEN: usize> SigningKey<A, SIG_LEN> for CompositeMLDSAPrivateKey<A>
where
    A: CompositeSignatureLen<SIG_LEN>,
{
    type Signer<'k>
        = CompositeMLDSAFixedLengthSigner<'k, A>
    where
        Self: 'k;

    fn create_signer<'k>(
        &'k self,
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
    ) -> Result<CompositeMLDSAFixedLengthSigner<'k, A>, SignatureError> {
        CompositeMLDSASigner::new(self, ctx, rng).map(CompositeMLDSAFixedLengthSigner)
    }
}

impl<A, const SIG_LEN: usize> OneShotSigningKey<A, SIG_LEN> for CompositeMLDSAPrivateKey<A>
where
    A: CompositeSignatureLen<SIG_LEN>,
{
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: A::Context<'_>,
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        let signer = SigningKey::<A, SIG_LEN>::create_signer(self, ctx, rng);
        sign_out_with_signer(signer, msg, output)
    }
}

impl<A: CompositeMLDSA> CompositeMLDSAPrivateKey<A> {
    /// Composite-ML-DSA.Sign_ph (RFC 10073 Section 10.5): the signature
    /// [`sign_variable_length_out`](VariableLengthOneShotSigningKey::sign_variable_length_out)
    /// makes over the message, with PH( M ) computed elsewhere, `ph`, the `A::PH_LEN` bytes
    /// [`CompositeMLDSAPreHasher`](crate::mldsa_composite::CompositeMLDSAPreHasher) gives. It is
    /// written into the front of `out`, which is zeroized first and must be at least
    /// `A::SIG_MAX_LEN` long; returns its length.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ph` is not `A::PH_LEN` bytes or `out` is shorter than
    /// `A::SIG_MAX_LEN`, before any randomness is drawn; otherwise as
    /// [`sign_variable_length_out`](VariableLengthOneShotSigningKey::sign_variable_length_out).
    /// `out` is left zero on an error.
    pub fn sign_ph_out(
        &self,
        ph: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        out.fill(0);
        let result = self.sign_ph_into(ph, ctx, rng, out);
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    fn sign_ph_into(
        &self,
        ph: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, SignatureError> {
        service_gate::admit_signature()?;
        let ph = caller_ph::<A>(ph)?;
        check_signature_room::<A>(out)?;
        let ctx = Ctx::new(ctx)?;
        let mut mldsa = <A::MLDSA as MLDSAComponent>::create_signer(&self.mldsa, A::LABEL, rng)?;
        let mut trad = <A::Traditional as TradComponent>::create_signer(&self.trad, rng)?;
        // "Identical to Composite-ML-DSA<OID>.Sign (sk, M, ctx) but replace the internally
        // generated PH( M ) from Step 2 ... with ph". The component signers are made here, and
        // finished once, here.
        let m_prime = MessageRepresentative::new::<A>(&ctx, &ph[..A::PH_LEN]);
        sign_m_prime::<A>(&mut mldsa, &mut trad, &finish_token(), m_prime.as_slice(), out)
    }

    /// [`sign_ph_out`](Self::sign_ph_out) into a `Vec` of exactly the signature's length.
    ///
    /// Only available with the `alloc` feature.
    ///
    /// # Errors
    /// As [`sign_ph_out`](Self::sign_ph_out).
    #[cfg(feature = "alloc")]
    pub fn sign_ph(
        &self,
        ph: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<alloc::vec::Vec<u8>, SignatureError> {
        let mut out = alloc::vec![0u8; A::SIG_MAX_LEN];
        let written = self.sign_ph_out(ph, ctx, rng, &mut out)?;
        out.truncate(written);
        Ok(out)
    }
}

/// Composite-ML-DSA.Verify (RFC 10073 Section 3.3) under the application context `ctx`, the one
/// the signature was made under, for every algorithm: `MAX_SIG_LEN` is `A::SIG_MAX_LEN`.
///
/// # Errors
/// [`SignatureError::LengthError`] if `ctx` is longer than [`MAX_CTX_LEN`], and as the verifier's
/// final (see [`CompositeMLDSAVerifier`]). With the `fips` feature, ahead of both,
/// `SignatureError::SelfTestNotPassed` if the FIPS 140-3 module refuses.
impl<A, const MAX_SIG_LEN: usize> VerifyingKey<A, MAX_SIG_LEN> for CompositeMLDSAPublicKey<A>
where
    A: CompositeMaxSignatureLen<MAX_SIG_LEN>,
{
    type Verifier<'k>
        = CompositeMLDSAVerifier<'k, A>
    where
        Self: 'k;

    fn create_verifier<'k>(
        &'k self,
        ctx: A::Context<'_>,
    ) -> Result<CompositeMLDSAVerifier<'k, A>, SignatureError> {
        const { assert!(MAX_SIG_LEN == A::SIG_MAX_LEN) };
        service_gate::admit_signature()?;
        Ok(CompositeMLDSAVerifier { pk: self, ph: A::PH::default(), ctx: Ctx::new(ctx)? })
    }
}

impl<A, const MAX_SIG_LEN: usize> OneShotVerifyingKey<A, MAX_SIG_LEN> for CompositeMLDSAPublicKey<A>
where
    A: CompositeMaxSignatureLen<MAX_SIG_LEN>,
{
    fn verify(&self, msg: &[u8], ctx: A::Context<'_>, sig: &[u8]) -> Result<(), SignatureError> {
        let verifier = VerifyingKey::<A, MAX_SIG_LEN>::create_verifier(self, ctx)?;
        verify_with_verifier(verifier, msg, sig)
    }
}

impl<A: CompositeMLDSA> CompositeMLDSAPublicKey<A> {
    /// [`verify`](OneShotVerifyingKey::verify) with PH( M ) computed elsewhere, `ph`: the
    /// verifying twin of [`CompositeMLDSAPrivateKey::sign_ph_out`].
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `ph` is not `A::PH_LEN` bytes; otherwise as
    /// [`verify`](OneShotVerifyingKey::verify).
    pub fn verify_ph(&self, ph: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        service_gate::admit_signature()?;
        let ph = caller_ph::<A>(ph)?;
        let ctx = Ctx::new(ctx)?;
        let m_prime = MessageRepresentative::new::<A>(&ctx, &ph[..A::PH_LEN]);
        verify_m_prime(self, m_prime.as_slice(), sig)
    }
}
