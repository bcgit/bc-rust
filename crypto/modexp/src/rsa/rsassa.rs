//! The signature roles over any RSA signature algorithm; described on [`RSASignatureAlgorithm`].

use crate::rsa::emsa_pkcs1_v1_5::HASH_LEN_ERROR;
use crate::rsa::keygen::fill_bytes;
use crate::rsa::keys::{RSAPrivateComponents, RSAPrivateKey, RSAPublicKey};
use crate::rsa::mgf1::MAX_HASH_LEN;
use crate::rsa::rsa_core::{rsasp1, rsavp1};
use crate::rsa::service_gate;
use crate::rsa::size::{RSASigningSize, RSASize};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey,
    OneShotVerifyingKey, SignatureAlgorithm, SigningKey, VerifyingKey, sign_out_with_signer,
    verify_with_verifier,
};
use bouncycastle_core::traits::{
    AlgorithmInfo, FinishToken, Hash, HashAlgParams, HashOneShot, RNG, SignatureSigner,
    SignatureVerifier,
};

/// An RSA signature algorithm: the modulus size, the message hash, and the scheme's EMSA
/// verification. A key over it, [`RSAPrivateKey<A>`] / [`RSAPublicKey<A>`], signs and verifies
/// under it through the key roles; under another algorithm of its size a private key hands out a
/// signer only where the caller names that algorithm
/// ([`RSAPrivateKey::create_signer_with_algorithm`]).
///
/// The encodings' `K_LEN` is the size's modulus length and no other, checked when the method is
/// instantiated:
///
/// ```compile_fail,E0080
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSASignatureAlgorithm;
/// use bouncycastle_modexp::rsa::RSASSA_PSS;
/// use bouncycastle_digest::sha2::SHA256;
/// let _ = RSASSA_PSS::<RSA2048, SHA256>::emsa_verify::<128>(&[0u8; 32], &[0u8; 128]);
/// ```
///
/// ```
/// use bouncycastle_modexp::rsa::RSA2048;
/// use bouncycastle_modexp::rsa::RSASignatureAlgorithm;
/// use bouncycastle_modexp::rsa::RSASSA_PSS;
/// use bouncycastle_digest::sha2::SHA256;
/// assert!(!RSASSA_PSS::<RSA2048, SHA256>::emsa_verify::<256>(&[0u8; 32], &[0u8; 256]));
/// ```
///
/// The signature roles over any RSA signature algorithm: [`RSASignatureAlgorithm`] is what a
/// scheme-and-hash marker ([`RSASSA_PKCS1_v1_5<K, H>`](crate::rsa::RSASSA_PKCS1_v1_5),
/// [`RSASSA_PSS<K, H, P>`](crate::rsa::RSASSA_PSS)) implements, the size,
/// the hash and the scheme's EMSA verification, with its signing side on
/// [`RSADeterministicSignatureAlgorithm`] (PKCS#1 v1.5, which draws nothing) or
/// [`RSARandomizedSignatureAlgorithm`] (PSS, with its salt); the three workers and the role
/// impls on [`RSAPrivateKey<A>`] and [`RSAPublicKey<A>`] are written once over them, RSASP1 /
/// RSAVP1 around the scheme's encoding (RFC 8017 §8.1.1, §8.1.2, §8.2.1, §8.2.2 and RFC 8702
/// §3.2.1 as one orchestration). The `*_from_hash` functions take the message hash rather than
/// the message, for a caller that already holds the digest. Sealed: the markers are the
/// library's, so a role impl exists for every pairing and no other.
pub trait RSASignatureAlgorithm:
    for<'c> SignatureAlgorithm<Context<'c> = ()> + sealed::Sealed
{
    /// The modulus size.
    type Size: RSASize;
    /// The message hash (for PSS-SHAKE, the XOF read at its hash length).
    type Hash: HashOneShot + HashAlgParams;

    /// The scheme's verification of the recovered `EM` against the message hash: EMSA-PKCS1-v1_5's
    /// decoding or EMSA-PSS-VERIFY. False for an `m_hash` that is not one output of the hash.
    fn emsa_verify<const K_LEN: usize>(m_hash: &[u8], em: &[u8; K_LEN]) -> bool;
}

/// An RSA signature algorithm whose encoding takes nothing but the hash: RSASSA-PKCS1-v1_5. Its
/// keys sign through [`DeterministicSigningKey`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an RSA signature algorithm that signs without drawing randomness, so its keys are not `DeterministicSigningKey`s",
    note = "an algorithm that draws a salt (RSASSA-PSS, unless its parameters have none) has keys that sign through `SigningKey`: `create_signer(ctx, rng)`, and in `bouncycastle-pkix` `KeySigner::new(&key, rng)`"
)]
pub trait RSADeterministicSignatureAlgorithm: RSASignatureAlgorithm {
    /// EMSA-PKCS1-v1_5-ENCODE of the message hash.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `m_hash` is not one output of the hash.
    fn emsa_encode<const K_LEN: usize>(m_hash: &[u8]) -> Result<[u8; K_LEN], SignatureError>;
}

/// An RSA signature algorithm whose encoding takes a salt: RSASSA-PSS under salted parameters.
/// Its keys sign through [`SigningKey`], the salt drawn from the RNG when the signer is made.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an RSA signature algorithm that draws randomness, so its keys are not `SigningKey`s",
    note = "RSASSA-PKCS1-v1_5 draws nothing: its keys sign through `DeterministicSigningKey`, `create_signer_deterministic(ctx)`, and in `bouncycastle-pkix` `DeterministicKeySigner::new(&key)`"
)]
pub trait RSARandomizedSignatureAlgorithm: RSASignatureAlgorithm {
    /// The salt length in bytes, at most 64 (`MAX_HASH_LEN`, the signer's buffer).
    const SALT_LEN: usize;

    /// EMSA-PSS-ENCODE of the message hash with `salt`, `SALT_LEN` bytes.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `m_hash` is not one output of the hash or `salt` is
    /// not `SALT_LEN` bytes; [`SignatureError::EncodingError`] if the modulus is too short for
    /// the hash and the salt (RFC 8017 §9.1.1 step 3), which no pairing that signs is.
    fn emsa_encode<const K_LEN: usize>(
        m_hash: &[u8],
        salt: &[u8],
    ) -> Result<[u8; K_LEN], SignatureError>;
}

/// The signer [`SigningKey::create_signer`] hands out for a randomized algorithm: the key,
/// borrowed, the hash state, and the salt drawn when it was made.
pub struct RSASigner<'k, A: RSARandomizedSignatureAlgorithm> {
    components: &'k RSAPrivateComponents<A::Size>,
    hash: A::Hash,
    salt: [u8; MAX_HASH_LEN],
}

impl<A: RSARandomizedSignatureAlgorithm> RSASigner<'_, A> {
    /// Replaces the drawn salt with `salt`, the algorithm's salt length (a compile-time check),
    /// for a known-answer test: the signature is then a function of the key and the message
    /// alone.
    ///
    /// # Panics
    /// With the `fips` feature, in the FIPS 140-3 error state.
    pub fn set_salt<const N: usize>(&mut self, salt: [u8; N]) {
        const { assert!(N == A::SALT_LEN, "the salt is the algorithm's salt length") };
        service_gate::assert_operational(A::ALG_NAME);
        self.salt[..N].copy_from_slice(&salt);
    }
}

/// The signer [`DeterministicSigningKey::create_signer_deterministic`] hands out: the key,
/// borrowed, and the hash state.
pub struct RSADeterministicSigner<'k, A: RSADeterministicSignatureAlgorithm> {
    components: &'k RSAPrivateComponents<A::Size>,
    hash: A::Hash,
}

impl<'k, A: RSADeterministicSignatureAlgorithm> RSADeterministicSigner<'k, A> {
    /// A signer that has asked no gate: for a caller that has, and for the RSA self-test, which
    /// the gate waits for.
    pub(in crate::rsa) fn new_ungated(components: &'k RSAPrivateComponents<A::Size>) -> Self {
        Self { components, hash: A::Hash::default() }
    }
}

/// The verifier [`VerifyingKey::create_verifier`] hands out: the key, borrowed, and the hash
/// state.
pub struct RSAVerifier<'k, A: RSASignatureAlgorithm> {
    pk: &'k RSAPublicKey<A>,
    hash: A::Hash,
}

impl<'k, A: RSASignatureAlgorithm> RSAVerifier<'k, A> {
    /// A verifier that has asked no gate, as [`RSADeterministicSigner::new_ungated`].
    pub(in crate::rsa) fn new_ungated(pk: &'k RSAPublicKey<A>) -> Self {
        Self { pk, hash: A::Hash::default() }
    }
}

impl<A, const K_LEN: usize> SigningKey<A, K_LEN> for RSAPrivateKey<A>
where
    A: RSARandomizedSignatureAlgorithm,
    // Only a signing size signs: the verify-only sizes, RSA-1024/1536, do not implement
    // RSASigningSize, so this impl does not exist for them -- the `rsa` module's `# Scope` at compile
    // time.
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    type Signer<'k>
        = RSASigner<'k, A>
    where
        Self: 'k;

    /// Draws EMSA-PSS-ENCODE step 4's salt from `rng` when the signer is made, as ECDSA draws
    /// `k`. RSA has no context, so `ctx` is `()`.
    ///
    /// # Errors
    /// [`KeyMaterialError::ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)
    /// for a key that was never filled, before anything is drawn, as is, with the `fips` feature,
    /// `KeyMaterialError::WeakKey` for a key whose `e` is not above 2^16 (the `rsa` module's "The
    /// `fips` feature"); [`SignatureError::RNGError`] if the RNG fails to deliver, a draw shorter
    /// than the salt included.
    fn create_signer<'k>(
        &'k self,
        _ctx: (),
        rng: &mut dyn RNG,
    ) -> Result<Self::Signer<'k>, SignatureError> {
        self.create_signer_with_algorithm::<A>(rng)
    }
}

impl<A: RSASignatureAlgorithm> RSAPrivateKey<A> {
    /// The signer of this key under another randomized algorithm of its size, RSASSA-PSS over
    /// another hash, say, or from an RSASSA-PKCS1-v1_5 key: what
    /// [`components().key::<A2>()`](RSAPrivateComponents::key)'s key hands out from
    /// [`SigningKey::create_signer`], borrowing this key and making no copy of it.
    ///
    /// An algorithm of another size is not one of this key's:
    ///
    /// ```compile_fail,E0271
    /// use bouncycastle_modexp::rsa::RSAPrivateKey;
    /// use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
    /// use bouncycastle_modexp::rsa::rsa_3072::RSA3072_PSS_SHA256;
    /// fn signer(sk: &RSAPrivateKey<RSA2048_PKCS1_v1_5_SHA256>, rng: &mut dyn bouncycastle_core::traits::RNG) {
    ///     let _ = sk.create_signer_with_algorithm::<RSA3072_PSS_SHA256>(rng);
    /// }
    /// ```
    ///
    /// ```
    /// use bouncycastle_modexp::rsa::RSAPrivateKey;
    /// use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256};
    /// fn signer(sk: &RSAPrivateKey<RSA2048_PKCS1_v1_5_SHA256>, rng: &mut dyn bouncycastle_core::traits::RNG) {
    ///     let _ = sk.create_signer_with_algorithm::<RSA2048_PSS_SHA256>(rng);
    /// }
    /// ```
    ///
    /// # Errors
    /// As [`SigningKey::create_signer`].
    pub fn create_signer_with_algorithm<'k, A2>(
        &'k self,
        rng: &mut dyn RNG,
    ) -> Result<RSASigner<'k, A2>, SignatureError>
    where
        A2: RSARandomizedSignatureAlgorithm<Size = A::Size>,
        A::Size: RSASigningSize,
    {
        const { assert!(A2::SALT_LEN <= MAX_HASH_LEN, "the salt fits the signer's buffer") };
        service_gate::admit_signing()?;
        self.check_filled()?;
        service_gate::admit_signing_key(self.components())?;
        let mut salt = [0u8; MAX_HASH_LEN];
        fill_bytes(rng, &mut salt[..A2::SALT_LEN]).map_err(SignatureError::RNGError)?;
        Ok(RSASigner { components: self.components(), hash: A2::Hash::default(), salt })
    }

    /// The signer of this key under another deterministic algorithm of its size,
    /// RSASSA-PKCS1-v1_5 over another hash, say, or from an RSASSA-PSS key: what
    /// [`components().key::<A2>()`](RSAPrivateComponents::key)'s key hands out from
    /// [`DeterministicSigningKey::create_signer_deterministic`], borrowing this key and making
    /// no copy of it.
    ///
    /// # Errors
    /// As [`DeterministicSigningKey::create_signer_deterministic`].
    pub fn create_signer_deterministic_with_algorithm<'k, A2>(
        &'k self,
    ) -> Result<RSADeterministicSigner<'k, A2>, SignatureError>
    where
        A2: RSADeterministicSignatureAlgorithm<Size = A::Size>,
        A::Size: RSASigningSize,
    {
        service_gate::admit_signing()?;
        self.check_filled()?;
        service_gate::admit_signing_key(self.components())?;
        Ok(RSADeterministicSigner::new_ungated(self.components()))
    }
}

impl<A, const K_LEN: usize> OneShotSigningKey<A, K_LEN> for RSAPrivateKey<A>
where
    A: RSARandomizedSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn sign_out(
        &self,
        msg: &[u8],
        ctx: (),
        rng: &mut dyn RNG,
        output: &mut [u8; K_LEN],
    ) -> Result<usize, SignatureError> {
        let signer = SigningKey::<A, K_LEN>::create_signer(self, ctx, rng);
        sign_out_with_signer(signer, msg, output)
    }
}

impl<A, const K_LEN: usize> DeterministicSigningKey<A, K_LEN> for RSAPrivateKey<A>
where
    A: RSADeterministicSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    type Signer<'k>
        = RSADeterministicSigner<'k, A>
    where
        Self: 'k;

    /// RSA has no context, so `ctx` is `()`.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] for a non-empty `ctx`;
    /// [`KeyMaterialError::ActingOnZeroizedKey`](bouncycastle_core::errors::KeyMaterialError::ActingOnZeroizedKey)
    /// for a key that was never filled; with the `fips` feature, `KeyMaterialError::WeakKey` for
    /// a key whose `e` is not above 2^16.
    fn create_signer_deterministic<'k>(
        &'k self,
        _ctx: (),
    ) -> Result<Self::Signer<'k>, SignatureError> {
        self.create_signer_deterministic_with_algorithm::<A>()
    }
}

impl<A, const K_LEN: usize> DeterministicOneShotSigningKey<A, K_LEN> for RSAPrivateKey<A>
where
    A: RSADeterministicSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn sign_deterministic_out(
        &self,
        msg: &[u8],
        ctx: (),
        output: &mut [u8; K_LEN],
    ) -> Result<usize, SignatureError> {
        let signer = DeterministicSigningKey::<A, K_LEN>::create_signer_deterministic(self, ctx);
        sign_out_with_signer(signer, msg, output)
    }
}

impl<A, const K_LEN: usize> VerifyingKey<A, K_LEN> for RSAPublicKey<A>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    type Verifier<'k>
        = RSAVerifier<'k, A>
    where
        Self: 'k;

    /// RSA has no context, so `ctx` is `()`.
    ///
    /// # Errors
    /// None, but with the `fips` feature `SelfTestNotPassed`, if the RSA self-test has not passed.
    fn create_verifier<'k>(&'k self, _ctx: ()) -> Result<Self::Verifier<'k>, SignatureError> {
        service_gate::admit_signing()?;
        Ok(RSAVerifier::new_ungated(self))
    }
}

impl<A, const K_LEN: usize> OneShotVerifyingKey<A, K_LEN> for RSAPublicKey<A>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    fn verify(&self, msg: &[u8], ctx: (), sig: &[u8]) -> Result<(), SignatureError> {
        let verifier = VerifyingKey::<A, K_LEN>::create_verifier(self, ctx)?;
        verify_with_verifier(verifier, msg, sig)
    }
}

impl<A: RSARandomizedSignatureAlgorithm> AlgorithmInfo for RSASigner<'_, A> {
    fn alg_name(&self) -> &'static str {
        A::ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        A::MAX_SECURITY_STRENGTH
    }
}

impl<A, const K_LEN: usize> SignatureSigner<K_LEN> for RSASigner<'_, A>
where
    A: RSARandomizedSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        service_gate::assert_operational(A::ALG_NAME);
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; K_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        service_gate::check_signature()?;
        let h_len = A::Hash::OUTPUT_LEN;
        let mut m_hash = [0u8; MAX_HASH_LEN];
        self.hash.finish_into(token, &mut m_hash[..h_len]);
        *output = components_sign_from_hash_with_salt::<A, K_LEN>(
            self.components,
            &m_hash[..h_len],
            &self.salt[..A::SALT_LEN],
        )?;
        Ok(K_LEN)
    }
}

impl<A: RSADeterministicSignatureAlgorithm> AlgorithmInfo for RSADeterministicSigner<'_, A> {
    fn alg_name(&self) -> &'static str {
        A::ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        A::MAX_SECURITY_STRENGTH
    }
}

impl<A, const K_LEN: usize> SignatureSigner<K_LEN> for RSADeterministicSigner<'_, A>
where
    A: RSADeterministicSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        service_gate::assert_operational(A::ALG_NAME);
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_into(
        &mut self,
        token: &FinishToken,
        output: &mut [u8; K_LEN],
    ) -> Result<usize, SignatureError> {
        output.fill(0);
        service_gate::check_signature()?;
        let h_len = A::Hash::OUTPUT_LEN;
        let mut m_hash = [0u8; MAX_HASH_LEN];
        self.hash.finish_into(token, &mut m_hash[..h_len]);
        *output =
            components_sign_from_hash_deterministic::<A, K_LEN>(self.components, &m_hash[..h_len])?;
        Ok(K_LEN)
    }
}

impl<A: RSASignatureAlgorithm> AlgorithmInfo for RSAVerifier<'_, A> {
    fn alg_name(&self) -> &'static str {
        A::ALG_NAME
    }

    fn max_security_strength(&self) -> SecurityStrength {
        A::MAX_SECURITY_STRENGTH
    }
}

impl<A, const K_LEN: usize> SignatureVerifier for RSAVerifier<'_, A>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    fn do_update(&mut self, msg_chunk: &[u8]) {
        service_gate::assert_operational(A::ALG_NAME);
        self.hash.do_update(msg_chunk);
    }

    fn finish_signature_verify(
        &mut self,
        token: &FinishToken,
        sig: &[u8],
    ) -> Result<(), SignatureError> {
        service_gate::check_signature()?;
        // RFC 8017 §8.1.2 / §8.2.2 step 1: a signature of the wrong length is rejected for its
        // length.
        let sig: &[u8; K_LEN] = sig.try_into().map_err(|_| {
            SignatureError::LengthError("RSA signature must be exactly the modulus length")
        })?;
        let h_len = A::Hash::OUTPUT_LEN;
        let mut m_hash = [0u8; MAX_HASH_LEN];
        self.hash.finish_into(token, &mut m_hash[..h_len]);
        // Step 2.b: RSAVP1's "signature representative out of range" is "invalid signature" here;
        // one answer for every way a signature can fail.
        verify_from_hash_ungated::<A, K_LEN>(self.pk, &m_hash[..h_len], sig)
            .map_err(|_| SignatureError::SignatureVerificationFailed)
    }
}

/// A randomized algorithm's signature of the message hash `m_hash` under `salt` (RFC 8017
/// §8.1.1 with the salt the caller's): the scheme's encoding, then RSASP1.
///
/// # Errors
/// [`SignatureError::LengthError`] if `m_hash` is not `A::Hash::OUTPUT_LEN` bytes or `salt` is
/// not `A::SALT_LEN` bytes; [`SignatureError::ComputationFault`] if the result fails RSASP1's
/// check; [`SignatureError::DecodingError`] if the encoded message is not below `n` (RSASP1
/// step 1), which a correct encoding never is; with the `fips` feature, `SelfTestNotPassed`,
/// ahead of these, where the RSA self-test has not passed, and then `KeyMaterialError::WeakKey`
/// for a key whose `e` is not above 2^16.
pub fn sign_from_hash_with_salt<A, const K_LEN: usize>(
    sk: &RSAPrivateKey<A>,
    m_hash: &[u8],
    salt: &[u8],
) -> Result<[u8; K_LEN], SignatureError>
where
    A: RSARandomizedSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    service_gate::admit_signing()?;
    service_gate::admit_signing_key(sk.components())?;
    components_sign_from_hash_with_salt::<A, K_LEN>(sk.components(), m_hash, salt)
}

/// [`sign_from_hash_with_salt`] over the components a key of any algorithm of `A`'s size holds.
fn components_sign_from_hash_with_salt<A, const K_LEN: usize>(
    components: &RSAPrivateComponents<A::Size>,
    m_hash: &[u8],
    salt: &[u8],
) -> Result<[u8; K_LEN], SignatureError>
where
    A: RSARandomizedSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    let em = A::emsa_encode::<K_LEN>(m_hash, salt)?;
    let m = A::Size::limbs_from_be_bytes(&em);
    let s = rsasp1::<A::Size>(components, &m)?;
    Ok(A::Size::be_bytes_from_limbs(&s))
}

/// A randomized algorithm's signature of the message hash `m_hash`, the salt drawn from `rng`:
/// RFC 8017 §8.1.1.
///
/// # Errors
/// [`SignatureError::LengthError`] if `m_hash` is not `A::Hash::OUTPUT_LEN` bytes, and
/// `ActingOnZeroizedKey` for a key that was never filled, before anything is drawn; [`SignatureError::RNGError`] if the RNG fails to deliver; else as
/// [`sign_from_hash_with_salt`].
pub fn sign_from_hash<A, const K_LEN: usize>(
    sk: &RSAPrivateKey<A>,
    m_hash: &[u8],
    rng: &mut dyn RNG,
) -> Result<[u8; K_LEN], SignatureError>
where
    A: RSARandomizedSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    const { assert!(A::SALT_LEN <= MAX_HASH_LEN, "the salt fits the buffer") };
    service_gate::admit_signing()?;
    if m_hash.len() != A::Hash::OUTPUT_LEN {
        return Err(HASH_LEN_ERROR);
    }
    sk.check_filled()?;
    service_gate::admit_signing_key(sk.components())?;
    let mut salt = [0u8; MAX_HASH_LEN];
    fill_bytes(rng, &mut salt[..A::SALT_LEN]).map_err(SignatureError::RNGError)?;
    components_sign_from_hash_with_salt::<A, K_LEN>(sk.components(), m_hash, &salt[..A::SALT_LEN])
}

/// A deterministic algorithm's signature of the message hash `m_hash`: RFC 8017 §8.2.1, the
/// scheme's encoding, then RSASP1.
///
/// # Errors
/// As [`sign_from_hash_with_salt`], there being no salt.
pub fn sign_from_hash_deterministic<A, const K_LEN: usize>(
    sk: &RSAPrivateKey<A>,
    m_hash: &[u8],
) -> Result<[u8; K_LEN], SignatureError>
where
    A: RSADeterministicSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    service_gate::admit_signing()?;
    service_gate::admit_signing_key(sk.components())?;
    components_sign_from_hash_deterministic::<A, K_LEN>(sk.components(), m_hash)
}

/// [`sign_from_hash_deterministic`] over the components a key of any algorithm of `A`'s size
/// holds.
fn components_sign_from_hash_deterministic<A, const K_LEN: usize>(
    components: &RSAPrivateComponents<A::Size>,
    m_hash: &[u8],
) -> Result<[u8; K_LEN], SignatureError>
where
    A: RSADeterministicSignatureAlgorithm,
    A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN]>,
{
    let em = A::emsa_encode::<K_LEN>(m_hash)?;
    let m = A::Size::limbs_from_be_bytes(&em);
    let s = rsasp1::<A::Size>(components, &m)?;
    Ok(A::Size::be_bytes_from_limbs(&s))
}

/// Verification of `signature` against the message hash `m_hash` (RFC 8017 §8.1.2 / §8.2.2):
/// RSAVP1, then the scheme's verification of the recovered encoding.
///
/// # Errors
/// [`SignatureError::LengthError`] if `m_hash` is not `A::Hash::OUTPUT_LEN` bytes,
/// [`SignatureError::DecodingError`] if the signature representative is not below `n`
/// (RSAVP1 step 1), [`SignatureError::SignatureVerificationFailed`] if the encoding does not
/// verify; with the `fips` feature, `SelfTestNotPassed`, ahead of these, where the RSA
/// self-test has not passed.
pub fn verify_from_hash<A, const K_LEN: usize>(
    pk: &RSAPublicKey<A>,
    m_hash: &[u8],
    signature: &[u8; K_LEN],
) -> Result<(), SignatureError>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    service_gate::admit_signing()?;
    verify_from_hash_ungated::<A, K_LEN>(pk, m_hash, signature)
}

/// [`verify_from_hash`] for the verifier, which has asked already and reads every error of this
/// as an invalid signature.
fn verify_from_hash_ungated<A, const K_LEN: usize>(
    pk: &RSAPublicKey<A>,
    m_hash: &[u8],
    signature: &[u8; K_LEN],
) -> Result<(), SignatureError>
where
    A: RSASignatureAlgorithm,
    A::Size: RSASize<Modulus = [u8; K_LEN]>,
{
    if m_hash.len() != A::Hash::OUTPUT_LEN {
        return Err(HASH_LEN_ERROR);
    }
    let s = A::Size::limbs_from_be_bytes(signature);
    let m = rsavp1::<A::Size>(pk.components(), &s)?;
    let em = A::Size::be_bytes_from_limbs(&m);
    if A::emsa_verify::<K_LEN>(m_hash, &em) {
        Ok(())
    } else {
        Err(SignatureError::SignatureVerificationFailed)
    }
}

mod sealed {
    pub trait Sealed {}
    impl<K: crate::rsa::size::RSASize, H> Sealed
        for crate::rsa::rsassa_pkcs1_v1_5::RSASSA_PKCS1_v1_5<K, H>
    {
    }
    impl<K: crate::rsa::size::RSASize, H, P> Sealed for crate::rsa::rsassa_pss::RSASSA_PSS<K, H, P> {}
}
