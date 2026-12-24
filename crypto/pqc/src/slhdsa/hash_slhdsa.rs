//! HashSLH-DSA (FIPS 205, Algorithms 23 and 25): SLH-DSA over a digest of the message, for a
//! message too large to pass through the signing module whole, or hashed before the key is at hand.
//!
//! A HashSLH-DSA key is a view of an SLH-DSA key under one hash, made by `as_prehash::<H>()`: a
//! reference to the key, which copies nothing. [`HashSLHDSAPrivateKey`] and [`HashSLHDSAPublicKey`]
//! implement the signature roles over [`HashSLHDSA<P, H>`]; the streaming workers hash the message
//! as it arrives, and the pre-hash roles take a digest the caller made with `H`.
//!
//! Section 10.2 requires the digest to give "at least 8𝑛 bits of classical security strength
//! against both collision and second preimage attacks": a hash weaker than the parameter set is
//! refused with [`SignatureError::PreHashTooWeak`] when a worker is made and by the one-shots,
//! unless it is named as [`AnyStrength<H>`](crate::slhdsa::hazmat::AnyStrength). So SHA-256 and
//! SHAKE128 pair with the 128-bit sets only. Signing also requires `H` to be a
//! [`CollisionResistantHash`]; verifying does not.
//!
//! # 🚨 Security Considerations 🚨
//!
//! FIPS 205, Section 10.2: "While a single key pair may be used for both pure and pre-hash
//! signatures, it is recommended that each key pair only be used for one version or the other."
//! A HashSLH-DSA signature does not verify as an SLH-DSA one or under another hash (the domain
//! separator and the hash's OID are in 𝑀′), but nothing in the signature or the key says which it
//! is: the signature's identifier must.

#![allow(non_camel_case_types)]

use crate::slhdsa::params::{
    SLHDSA_SHA2_128fParams, SLHDSA_SHA2_128sParams, SLHDSA_SHA2_192fParams, SLHDSA_SHA2_192sParams,
    SLHDSA_SHA2_256fParams, SLHDSA_SHA2_256sParams,
};
use crate::slhdsa::params::{
    SLHDSA_SHAKE_128fParams, SLHDSA_SHAKE_128sParams, SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192sParams, SLHDSA_SHAKE_256fParams, SLHDSA_SHAKE_256sParams,
};
use crate::slhdsa::params::{SLHDSAParams, SignatureLen};
use crate::slhdsa::slhdsa::{check_ctx, slh_sign_internal, slh_verify_internal};
use crate::slhdsa::slhdsa_keys::{SLHDSAPrivateKey, SLHDSAPublicKey};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicPreHashSigningKey, DeterministicSigningKey,
    OneShotSigningKey, OneShotVerifyingKey, PreHash, PreHashAlgorithm, PreHashSigningKey,
    PreHashVerifyingKey, SignatureAlgorithm, SigningKey, VerifyingKey, verify_with_verifier,
};
use bouncycastle_core::traits::{
    Algorithm, AlgorithmOID, CollisionResistantHash, FinishToken, RNG, RNGExt, SignatureSigner,
    SignatureVerifier,
};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle_utils::const_str::ConstStr;
use bouncycastle_utils::secret::Secret;
use core::marker::PhantomData;

/// The buffer the pre-hash digest is finished into: 512 bits, the widest digest of a hash in this
/// library.
const MAX_PH_LEN: usize = 64;

/*** The algorithm ***/

/// HashSLH-DSA over the parameter set `P` with the pre-hash `H` (FIPS 205, Algorithms 23 and
/// 25): the algorithm marker the roles of [`HashSLHDSAPrivateKey`] and [`HashSLHDSAPublicKey`]
/// are implemented over. Its name is `HashSLH-DSA-SHA2-128s_with_SHA256` and so on, and its
/// strength the weaker of the parameter set's and the hash's.
///
/// A name exists for any pairing; the twelve NIST registered are the aliases below, which also
/// carry their OIDs. A pairing Section 10.2 rules out, SLH-DSA-SHA2-256s with SHA-256 say, is
/// reachable only under [`AnyStrength`](crate::slhdsa::hazmat::AnyStrength).
pub struct HashSLHDSA<P: SLHDSAParams, H: PreHash> {
    _phantom: PhantomData<(P, H)>,
}

impl<P: SLHDSAParams, H: PreHash> HashSLHDSA<P, H> {
    const NAME: ConstStr<64> = ConstStr::concat(&["Hash", P::ALG_NAME, "_with_", H::ALG_NAME]);
}

impl<P: SLHDSAParams, H: PreHash> Algorithm for HashSLHDSA<P, H> {
    const ALG_NAME: &'static str = Self::NAME.as_str();
    const MAX_SECURITY_STRENGTH: SecurityStrength =
        SecurityStrength::weaker_of(P::MAX_SECURITY_STRENGTH, H::MAX_SECURITY_STRENGTH);
}

/// The context string of FIPS 205, Algorithms 23 and 25, at most 255 bytes.
impl<P: SLHDSAParams, H: PreHash> SignatureAlgorithm for HashSLHDSA<P, H> {
    type Context<'c> = &'c [u8];
}

impl<P: SLHDSAParams, H: PreHash> PreHashAlgorithm for HashSLHDSA<P, H> {
    type Hash = H;
}

/// HashSLH-DSA-SHA2-128s with SHA-256.
pub type HashSLHDSA_SHA2_128s_with_SHA256 = HashSLHDSA<SLHDSA_SHA2_128sParams, SHA256>;
/// HashSLH-DSA-SHA2-128f with SHA-256.
pub type HashSLHDSA_SHA2_128f_with_SHA256 = HashSLHDSA<SLHDSA_SHA2_128fParams, SHA256>;
/// HashSLH-DSA-SHA2-192s with SHA-512.
pub type HashSLHDSA_SHA2_192s_with_SHA512 = HashSLHDSA<SLHDSA_SHA2_192sParams, SHA512>;
/// HashSLH-DSA-SHA2-192f with SHA-512.
pub type HashSLHDSA_SHA2_192f_with_SHA512 = HashSLHDSA<SLHDSA_SHA2_192fParams, SHA512>;
/// HashSLH-DSA-SHA2-256s with SHA-512.
pub type HashSLHDSA_SHA2_256s_with_SHA512 = HashSLHDSA<SLHDSA_SHA2_256sParams, SHA512>;
/// HashSLH-DSA-SHA2-256f with SHA-512.
pub type HashSLHDSA_SHA2_256f_with_SHA512 = HashSLHDSA<SLHDSA_SHA2_256fParams, SHA512>;
/// HashSLH-DSA-SHAKE-128s with SHAKE128.
pub type HashSLHDSA_SHAKE_128s_with_SHAKE128 = HashSLHDSA<SLHDSA_SHAKE_128sParams, SHAKE128>;
/// HashSLH-DSA-SHAKE-128f with SHAKE128.
pub type HashSLHDSA_SHAKE_128f_with_SHAKE128 = HashSLHDSA<SLHDSA_SHAKE_128fParams, SHAKE128>;
/// HashSLH-DSA-SHAKE-192s with SHAKE256.
pub type HashSLHDSA_SHAKE_192s_with_SHAKE256 = HashSLHDSA<SLHDSA_SHAKE_192sParams, SHAKE256>;
/// HashSLH-DSA-SHAKE-192f with SHAKE256.
pub type HashSLHDSA_SHAKE_192f_with_SHAKE256 = HashSLHDSA<SLHDSA_SHAKE_192fParams, SHAKE256>;
/// HashSLH-DSA-SHAKE-256s with SHAKE256.
pub type HashSLHDSA_SHAKE_256s_with_SHAKE256 = HashSLHDSA<SLHDSA_SHAKE_256sParams, SHAKE256>;
/// HashSLH-DSA-SHAKE-256f with SHAKE256.
pub type HashSLHDSA_SHAKE_256f_with_SHAKE256 = HashSLHDSA<SLHDSA_SHAKE_256fParams, SHAKE256>;

/// The DER encoding of `{ sigAlgs last }`, sigAlgs being 2.16.840.1.101.3.4.3.
const fn sig_algs_oid_der(last: u8) -> [u8; 11] {
    [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]
}

// The OIDs NIST assigned in the Computer Security Objects Register: id-hash-slh-dsa-sha2-128s-
// with-sha256 { sigAlgs 35 } through id-hash-slh-dsa-shake-256f-with-shake256 { sigAlgs 46 }.
impl AlgorithmOID for HashSLHDSA_SHA2_128s_with_SHA256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 35];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(35);
}
impl AlgorithmOID for HashSLHDSA_SHA2_128f_with_SHA256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 36];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(36);
}
impl AlgorithmOID for HashSLHDSA_SHA2_192s_with_SHA512 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 37];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(37);
}
impl AlgorithmOID for HashSLHDSA_SHA2_192f_with_SHA512 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 38];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(38);
}
impl AlgorithmOID for HashSLHDSA_SHA2_256s_with_SHA512 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 39];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(39);
}
impl AlgorithmOID for HashSLHDSA_SHA2_256f_with_SHA512 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 40];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(40);
}
impl AlgorithmOID for HashSLHDSA_SHAKE_128s_with_SHAKE128 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 41];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(41);
}
impl AlgorithmOID for HashSLHDSA_SHAKE_128f_with_SHAKE128 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 42];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(42);
}
impl AlgorithmOID for HashSLHDSA_SHAKE_192s_with_SHAKE256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 43];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(43);
}
impl AlgorithmOID for HashSLHDSA_SHAKE_192f_with_SHAKE256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 44];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(44);
}
impl AlgorithmOID for HashSLHDSA_SHAKE_256s_with_SHAKE256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 45];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(45);
}
impl AlgorithmOID for HashSLHDSA_SHAKE_256f_with_SHAKE256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 46];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(46);
}

/*** The checks and the signing and verifying bodies ***/

/// Section 10.2: the digest must give at least 8𝑛 bits of strength, which is the parameter set's
/// strength, unless the caller named the hash as `AnyStrength<H>`, which waives the rule.
fn check_hash_strength<P: SLHDSAParams, H: PreHash>() -> Result<(), SignatureError> {
    if !H::PRE_HASH_STRENGTH_RULE.is_waived() && H::MAX_SECURITY_STRENGTH < P::MAX_SECURITY_STRENGTH
    {
        return Err(SignatureError::PreHashTooWeak);
    }
    Ok(())
}

fn check_ph_len<H: PreHash>(ph: &[u8]) -> Result<(), SignatureError> {
    if ph.len() != H::OUTPUT_LEN {
        return Err(SignatureError::LengthError("pre-hash is not the hash's output length"));
    }
    Ok(())
}

/// Algorithm 23 (hash_slh_sign) from line 24 on, over a digest whose length is checked: 𝑀′ is
/// passed to slh_sign_internal as its parts rather than assembled.
fn sign_ph<P: SLHDSAParams, H: PreHash>(
    sk: &SLHDSAPrivateKey<P>,
    ph: &[u8],
    ctx: &[u8],
    addrnd: Option<&P::Seed>,
    output: &mut [u8],
) {
    // Line 24: 𝑀′ ← toByte(1, 1) ∥ toByte(|𝑐𝑡𝑥|, 1) ∥ 𝑐𝑡𝑥 ∥ OID ∥ PH_𝑀, the OID being the DER
    // encoding of the hash's, tag and length included (lines 10, 13, 16, 19 for the four the
    // algorithm lists).
    let prefix = [1u8, ctx.len() as u8];
    slh_sign_internal::<P>(&[&prefix, ctx, H::OID_DER, ph], sk, addrnd, output); // line 25
}

/// Algorithm 25 (hash_slh_verify) from line 20 on, over a digest whose length is checked.
fn verify_ph<P: SignatureLen<SIG_LEN>, H: PreHash, const SIG_LEN: usize>(
    pk: &SLHDSAPublicKey<P>,
    ph: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), SignatureError> {
    // Algorithm 20, line 1: a signature of any other length does not verify.
    let sig: &[u8; SIG_LEN] = sig
        .try_into()
        .map_err(|_| SignatureError::LengthError("signature is not SIG_LEN bytes"))?;
    let prefix = [1u8, ctx.len() as u8]; // line 20
    if slh_verify_internal::<P>(&[&prefix, ctx, H::OID_DER, ph], sig, pk) {
        // line 21
        Ok(())
    } else {
        Err(SignatureError::SignatureVerificationFailed)
    }
}

/// Algorithm 23, lines 8-23: PH_𝑀 ← H(𝑀), into the first `H::OUTPUT_LEN` bytes of `ph`.
fn hash_message<H: PreHash>(msg: &[u8], ph: &mut [u8; MAX_PH_LEN]) {
    const { assert!(H::OUTPUT_LEN <= MAX_PH_LEN, "the pre-hash digest fits MAX_PH_LEN") };
    let mut hash = H::default();
    hash.do_update(msg);
    hash.finish_into(&finish_token(), &mut ph[..H::OUTPUT_LEN]);
}

/// The signing one-shots over a message, after the strength and context checks: the message
/// hashed (lines 8-23), then [`sign_ph`].
fn sign_msg<P: SLHDSAParams, H: PreHash>(
    sk: &SLHDSAPrivateKey<P>,
    msg: &[u8],
    ctx: &[u8],
    addrnd: Option<&P::Seed>,
    output: &mut [u8],
) {
    // The digest of a message that may be confidential, so in a Secret (Section 3.1).
    let mut ph = Secret::<[u8; MAX_PH_LEN]>::new();
    hash_message::<H>(msg, &mut ph);
    sign_ph::<P, H>(sk, &ph[..H::OUTPUT_LEN], ctx, addrnd, output);
}

/// A context string held by a worker until its final, which is where 𝑀′ is formed.
struct HeldCtx {
    bytes: [u8; 255],
    len: usize,
}

impl HeldCtx {
    fn new(ctx: &[u8]) -> Self {
        let mut bytes = [0u8; 255];
        bytes[..ctx.len()].copy_from_slice(ctx);
        Self { bytes, len: ctx.len() }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/*** The workers ***/

/// A HashSLH-DSA signature in progress: hashes the message with `H` as it streams in, then signs
/// the digest (FIPS 205, Algorithm 23). Made by [`SigningKey::create_signer`] or
/// [`DeterministicSigningKey::create_signer_deterministic`] on a [`HashSLHDSAPrivateKey`]; it
/// borrows the SLH-DSA key behind the view.
///
/// It is not `Clone`: a copy would sign two messages with one 𝑎𝑑𝑑𝑟𝑛𝑑.
///
/// ```compile_fail,E0599
/// use bouncycastle_core::signature_key::DeterministicSigningKey;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_pqc::slhdsa::SLHDSA_SHA2_128fPrivateKey;
///
/// fn copy(sk: &SLHDSA_SHA2_128fPrivateKey) {
///     let signer = sk.as_prehash::<SHA256>().create_signer_deterministic(&[]).unwrap();
///     let _ = signer.clone();
/// }
/// ```
pub struct HashSLHDSASigner<'k, P: SLHDSAParams, H: PreHash> {
    sk: &'k SLHDSAPrivateKey<P>,
    hash: H,
    ctx: HeldCtx,
    /// 𝑎𝑑𝑑𝑟𝑛𝑑 for the hedged variant, drawn when the signer is made; `None` for the deterministic.
    addrnd: Option<Secret<P::Seed>>,
}

fn new_signer<'k, P: SLHDSAParams, H: PreHash>(
    sk: &'k SLHDSAPrivateKey<P>,
    ctx: &[u8],
    rng: Option<&mut dyn RNG>,
) -> Result<HashSLHDSASigner<'k, P, H>, SignatureError> {
    #[cfg(feature = "fips")]
    crate::slhdsa::self_test::require_passed()?;
    sk.check_filled()?;
    check_hash_strength::<P, H>()?;
    let ctx = HeldCtx::new(check_ctx(ctx)?); // lines 1-3
    let addrnd = match rng {
        Some(rng) => {
            let mut addrnd = Secret::<P::Seed>::new();
            rng.next_bytes_exact_out(addrnd.as_mut())?; // lines 4-7
            Some(addrnd)
        }
        None => None,
    };
    Ok(HashSLHDSASigner { sk, hash: H::default(), ctx, addrnd })
}

impl<P: SLHDSAParams, H: PreHash> Algorithm for HashSLHDSASigner<'_, P, H> {
    const ALG_NAME: &'static str = HashSLHDSA::<P, H>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = HashSLHDSA::<P, H>::MAX_SECURITY_STRENGTH;
}

impl<P: SignatureLen<SIG_LEN>, H: PreHash, const SIG_LEN: usize> SignatureSigner<SIG_LEN>
    for HashSLHDSASigner<'_, P, H>
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::assert_operational();
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::assert_operational();
        const { assert!(H::OUTPUT_LEN <= MAX_PH_LEN, "the pre-hash digest fits MAX_PH_LEN") };
        let mut ph = Secret::<[u8; MAX_PH_LEN]>::new();
        self.hash.finish_into(token, &mut ph[..H::OUTPUT_LEN]); // lines 8-23
        let addrnd = self.addrnd.as_deref();
        sign_ph::<P, H>(self.sk, &ph[..H::OUTPUT_LEN], self.ctx.as_slice(), addrnd, output);
        Ok(SIG_LEN)
    }
}

/// A HashSLH-DSA verification in progress: hashes the message with `H` as it streams in, then
/// verifies over the digest (FIPS 205, Algorithm 25). Made by [`VerifyingKey::create_verifier`] on
/// a [`HashSLHDSAPublicKey`]; it borrows the SLH-DSA key behind the view.
///
/// It is not `Clone`:
///
/// ```compile_fail,E0599
/// use bouncycastle_core::signature_key::VerifyingKey;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_pqc::slhdsa::SLHDSA_SHA2_128fPublicKey;
///
/// fn copy(pk: &SLHDSA_SHA2_128fPublicKey) {
///     let verifier = pk.as_prehash::<SHA256>().create_verifier(&[]).unwrap();
///     let _ = verifier.clone();
/// }
/// ```
pub struct HashSLHDSAVerifier<'k, P: SLHDSAParams, H: PreHash, const SIG_LEN: usize> {
    pk: &'k SLHDSAPublicKey<P>,
    hash: H,
    ctx: HeldCtx,
}

impl<P: SLHDSAParams, H: PreHash, const SIG_LEN: usize> Algorithm
    for HashSLHDSAVerifier<'_, P, H, SIG_LEN>
{
    const ALG_NAME: &'static str = HashSLHDSA::<P, H>::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = HashSLHDSA::<P, H>::MAX_SECURITY_STRENGTH;
}

impl<P: SignatureLen<SIG_LEN>, H: PreHash, const SIG_LEN: usize> SignatureVerifier
    for HashSLHDSAVerifier<'_, P, H, SIG_LEN>
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::assert_operational();
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_verify(
        &mut self,
        token: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::assert_operational();
        const { assert!(H::OUTPUT_LEN <= MAX_PH_LEN, "the pre-hash digest fits MAX_PH_LEN") };
        let mut ph = Secret::<[u8; MAX_PH_LEN]>::new();
        self.hash.finish_into(token, &mut ph[..H::OUTPUT_LEN]); // lines 4-19
        verify_ph::<P, H, SIG_LEN>(self.pk, &ph[..H::OUTPUT_LEN], self.ctx.as_slice(), sig)
    }
}

/*** The keys: views of the SLH-DSA keys under one hash ***/

/// A HashSLH-DSA private key: the view `as_prehash::<H>()` gives of an SLH-DSA private key, which
/// signs with [`HashSLHDSA<P, H>`] through the signing roles, over the message streamed or whole,
/// and through [`PreHashSigningKey`] and [`DeterministicPreHashSigningKey`] over a digest the
/// caller made with `H`. It holds no key material, and a signer it makes borrows the key, not the
/// view. It signs only where `H` is a [`CollisionResistantHash`].
pub struct HashSLHDSAPrivateKey<'k, P: SLHDSAParams, H> {
    sk: &'k SLHDSAPrivateKey<P>,
    _phantom: PhantomData<H>,
}

/// A HashSLH-DSA public key: the view `as_prehash::<H>()` gives of an SLH-DSA public key, which
/// verifies [`HashSLHDSA<P, H>`] signatures through [`VerifyingKey`], over the message streamed or
/// whole, and through [`PreHashVerifyingKey`] over a digest the caller made with `H`.
pub struct HashSLHDSAPublicKey<'k, P: SLHDSAParams, H> {
    pk: &'k SLHDSAPublicKey<P>,
    _phantom: PhantomData<H>,
}

// Written out, not derived: a derive would ask `P` and `H` to be `Copy`, and the view is a
// reference whatever they are.
impl<P: SLHDSAParams, H> Clone for HashSLHDSAPrivateKey<'_, P, H> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<P: SLHDSAParams, H> Copy for HashSLHDSAPrivateKey<'_, P, H> {}
impl<P: SLHDSAParams, H> Clone for HashSLHDSAPublicKey<'_, P, H> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<P: SLHDSAParams, H> Copy for HashSLHDSAPublicKey<'_, P, H> {}

impl<P: SLHDSAParams> SLHDSAPrivateKey<P> {
    /// The pre-hash form of this key, a [`HashSLHDSA<P, H>`] signing key. The view borrows the
    /// key; no key material is copied or moved.
    pub fn as_prehash<H: PreHash>(&self) -> HashSLHDSAPrivateKey<'_, P, H> {
        HashSLHDSAPrivateKey { sk: self, _phantom: PhantomData }
    }
}

impl<P: SLHDSAParams> SLHDSAPublicKey<P> {
    /// The pre-hash form of this key, a [`HashSLHDSA<P, H>`] verifying key. The view borrows the
    /// key and copies nothing.
    pub fn as_prehash<H: PreHash>(&self) -> HashSLHDSAPublicKey<'_, P, H> {
        HashSLHDSAPublicKey { pk: self, _phantom: PhantomData }
    }
}

/*** The signing roles ***/

/// FIPS 205, Algorithm 23 (hash_slh_sign), hedged, over the message as it streams in.
impl<'k, P, H, const SIG_LEN: usize> SigningKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPrivateKey<'k, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    // The signer borrows the key the view refers to, for the key's lifetime and not the view's.
    type Signer<'s>
        = HashSLHDSASigner<'k, P, H>
    where
        Self: 's;

    fn create_signer<'s>(
        &'s self,
        ctx: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'s>, SignatureError> {
        new_signer(self.sk, ctx, Some(rng))
    }
}

/// FIPS 205, Algorithm 23 (hash_slh_sign), hedged, over the whole message.
impl<P, H, const SIG_LEN: usize> OneShotSigningKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPrivateKey<'_, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.sk.check_filled()?;
        check_hash_strength::<P, H>()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        let mut addrnd = Secret::<P::Seed>::new();
        rng.next_bytes_exact_out(addrnd.as_mut())?; // lines 4-7
        sign_msg::<P, H>(self.sk, msg, ctx, Some(&*addrnd), output);
        Ok(SIG_LEN)
    }
}

/// FIPS 205, Algorithm 23 (hash_slh_sign), deterministic: lines 4-7 are skipped and 𝑎𝑑𝑑𝑟𝑛𝑑
/// omitted.
impl<'k, P, H, const SIG_LEN: usize> DeterministicSigningKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPrivateKey<'k, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    type Signer<'s>
        = HashSLHDSASigner<'k, P, H>
    where
        Self: 's;

    fn create_signer_deterministic<'s>(
        &'s self,
        ctx: &[u8],
    ) -> Result<Self::Signer<'s>, SignatureError> {
        new_signer(self.sk, ctx, None)
    }
}

impl<P, H, const SIG_LEN: usize> DeterministicOneShotSigningKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPrivateKey<'_, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: &[u8],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.sk.check_filled()?;
        check_hash_strength::<P, H>()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        sign_msg::<P, H>(self.sk, msg, ctx, None, output);
        Ok(SIG_LEN)
    }
}

/// FIPS 205, Algorithm 23 from line 24 on, hedged, over a digest the caller made with `H`.
impl<P, H, const SIG_LEN: usize> PreHashSigningKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPrivateKey<'_, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    fn sign_ph_out(
        &self,
        ph: &[u8],
        ctx: &[u8],
        rng: &mut dyn RNG,
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.sk.check_filled()?;
        check_hash_strength::<P, H>()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        check_ph_len::<H>(ph)?;
        let mut addrnd = Secret::<P::Seed>::new();
        rng.next_bytes_exact_out(addrnd.as_mut())?; // lines 4-7
        sign_ph::<P, H>(self.sk, ph, ctx, Some(&*addrnd), output);
        Ok(SIG_LEN)
    }
}

/// FIPS 205, Algorithm 23 from line 24 on, deterministic, over a digest the caller made with `H`.
impl<P, H, const SIG_LEN: usize> DeterministicPreHashSigningKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPrivateKey<'_, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash + CollisionResistantHash,
{
    fn sign_ph_deterministic_out(
        &self,
        ph: &[u8],
        ctx: &[u8],
        output: &mut [u8; SIG_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.sk.check_filled()?;
        check_hash_strength::<P, H>()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        check_ph_len::<H>(ph)?;
        sign_ph::<P, H>(self.sk, ph, ctx, None, output);
        Ok(SIG_LEN)
    }
}

/*** The verifying roles ***/

/// FIPS 205, Algorithm 25 (hash_slh_verify), over the message as it streams in.
impl<'k, P, H, const SIG_LEN: usize> VerifyingKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPublicKey<'k, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash,
{
    // As the signer: the verifier borrows the key, not the view.
    type Verifier<'s>
        = HashSLHDSAVerifier<'k, P, H, SIG_LEN>
    where
        Self: 's;

    fn create_verifier<'s>(&'s self, ctx: &[u8]) -> Result<Self::Verifier<'s>, SignatureError> {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.pk.check_filled()?;
        check_hash_strength::<P, H>()?;
        let ctx = HeldCtx::new(check_ctx(ctx)?); // lines 1-3
        Ok(HashSLHDSAVerifier { pk: self.pk, hash: H::default(), ctx })
    }
}

impl<P, H, const SIG_LEN: usize> OneShotVerifyingKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPublicKey<'_, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash,
{
    fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        verify_with_verifier(self.create_verifier(ctx)?, msg, sig)
    }
}

/// FIPS 205, Algorithm 25 from line 20 on, over a digest the caller made with `H`.
impl<P, H, const SIG_LEN: usize> PreHashVerifyingKey<HashSLHDSA<P, H>, SIG_LEN>
    for HashSLHDSAPublicKey<'_, P, H>
where
    P: SignatureLen<SIG_LEN>,
    H: PreHash,
{
    fn verify_ph(&self, ph: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        #[cfg(feature = "fips")]
        crate::slhdsa::self_test::require_passed()?;
        self.pk.check_filled()?;
        check_hash_strength::<P, H>()?;
        let ctx = check_ctx(ctx)?; // lines 1-3
        check_ph_len::<H>(ph)?;
        verify_ph::<P, H, SIG_LEN>(self.pk, ph, ctx, sig)
    }
}
