//! What a certificate or CMS generator signs with: a [`ContentSigner`] takes the bytes to
//! sign and hands back the encoded signature value, with the algorithm and digest identifiers
//! the structure names. [`KeySigner`] is one over any of `core`'s signing keys, and
//! [`DeterministicKeySigner`] over its deterministic ones; a key held elsewhere (a token, a
//! service) implements the trait itself.

use core::marker::PhantomData;

use crate::asn1::{Encode, Error, ErrorKind, OID, encode_to_slice};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotSigningKey, SigningKey,
    VariableLengthSigningKey,
};
use bouncycastle_core::traits::{
    AlgorithmOID, HashAlgParams, HashOneShot, RNG, SignatureSigner, VariableLengthSignatureSigner,
};

use crate::PKIXError;
use crate::operator::{
    ContentVerifierProvider, MAX_DIGEST_LEN, OnePassVerifierProvider, PKIXSignatureAlgorithm,
    PKIXVariableLengthSignatureAlgorithm, digest_as,
};
use crate::scratch::Scratch;
use crate::x509::AlgorithmIdentifier;

/// A signer for one signature: the bytes to sign are streamed in, the signature value is
/// written out in the form the structure carries (RFC 5758's DER `Ecdsa-Sig-Value`, RFC
/// 9881's raw ML-DSA signature), and the identifiers that go beside it are reported.
///
/// The digest is the one a CMS signer pairs with the signature algorithm (RFC 5652 Section
/// 5.3's message-digest attribute); a certificate signer does not use it. A signer over a
/// hash type has it from [`digest_identifier`] and [`digest_out`].
pub trait ContentSigner {
    /// The signature algorithm's identifier, as `signatureAlgorithm`.
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static>;

    /// The most octets [`do_final_out`](Self::do_final_out) writes: the working space a
    /// generator reserves for the value.
    fn max_signature_value_len(&self) -> usize;

    /// Takes the next bytes to sign.
    fn do_update(&mut self, data: &[u8]);

    /// Writes the signature value's octets into the front of `out` and returns their length.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] from the key, and [`PKIXError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`] if `out` is shorter than
    /// [`max_signature_value_len`](Self::max_signature_value_len).
    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError>;

    /// Signs `message`, the whole of what is signed, into the front of `out` and returns
    /// the value's length: [`do_update`](Self::do_update), then
    /// [`do_final_out`](Self::do_final_out). `out` is zeroized first and left so on every
    /// error.
    ///
    /// # Errors
    /// Those of [`do_final_out`](Self::do_final_out).
    fn sign_out(mut self, message: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>
    where
        Self: Sized,
    {
        self.do_update(message);
        zeroized_on_error(out, |out| self.do_final_out(out))
    }

    /// As [`sign_out`](Self::sign_out), allocating the value.
    ///
    /// # Errors
    /// Those of [`sign_out`](Self::sign_out), less the short `out`.
    #[cfg(feature = "alloc")]
    fn sign(mut self, message: &[u8]) -> Result<alloc::vec::Vec<u8>, PKIXError>
    where
        Self: Sized,
    {
        let mut out = alloc::vec![0u8; self.max_signature_value_len()];
        self.do_update(message);
        let len = self.do_final_out(&mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// The digest algorithm's identifier, as a CMS `digestAlgorithm`: with absent or NULL
    /// parameters (RFC 5754 Section 2), since what else names the digest, a time-stamp's
    /// signing certificate attribute among it, names it by its OID alone.
    ///
    /// # Errors
    /// The signer's own.
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError>;

    /// The digest of `content` under that algorithm, into the front of `out`; returns its
    /// length, which a builder refuses if it is zero or more than `out` holds.
    ///
    /// # Errors
    /// The signer's own, for a digest computed elsewhere.
    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError>;
}

/// What a signer's [`content_digest_out`](ContentSigner::content_digest_out) wrote, by the
/// length it returned.
///
/// # Errors
/// [`PKIXError::InvalidForCreation`] for a length that is zero or more than `out` holds.
pub(crate) fn digest_written(out: &[u8; MAX_DIGEST_LEN], len: usize) -> Result<&[u8], PKIXError> {
    match out.get(..len) {
        Some(digest) if !digest.is_empty() => Ok(digest),
        _ => Err(PKIXError::InvalidForCreation("the signer's digest is not of a digest's length")),
    }
}

/// `H`'s identifier with absent parameters, for
/// [`ContentSigner::digest_algorithm_identifier`].
///
/// # Errors
/// [`PKIXError::ASN1`] if `H`'s OID is not a valid object identifier.
pub fn digest_identifier<H: AlgorithmOID>() -> Result<AlgorithmIdentifier<'static>, PKIXError> {
    // `AlgorithmOID::OID_DER` is the whole TLV, whose contents follow a one-byte tag and,
    // for every hash here, a one-byte length.
    let oid = OID::new(H::OID_DER.get(2..).unwrap_or(&[]))
        .map_err(|e| Error::new(ErrorKind::InvalidValue(e), 0))?;
    Ok(AlgorithmIdentifier::new(oid))
}

/// `H(content)` into the front of `out`, for [`ContentSigner::content_digest_out`]; returns
/// its length.
pub fn digest_out<H: HashOneShot + HashAlgParams>(
    content: &[u8],
    out: &mut [u8; MAX_DIGEST_LEN],
) -> usize {
    const { assert!(H::OUTPUT_LEN <= MAX_DIGEST_LEN, "a digest longer than MAX_DIGEST_LEN") };
    H::hash_out(content, out)
}

/// A [`ContentSigner`] over a `core` signing key under `A`: the key's signer worker, with
/// the signature converted into `A`'s value form at the end and `A`'s digest reported.
///
/// ```
/// use bouncycastle_ec::P256;
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_rng::DefaultRNG;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_pkix::operator::{ContentSigner, KeySigner};
/// use bouncycastle_pkix::x509::{oid};
///
/// let mut rng = DefaultRNG::default();
/// let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
/// let mut signer = KeySigner::new(&sk, &mut rng).unwrap();
/// assert_eq!(signer.algorithm_identifier().algorithm, oid::ECDSA_WITH_SHA256);
/// signer.do_update(b"to be signed");
/// let mut value = [0u8; 80];
/// let len = signer.do_final_out(&mut value).unwrap();
/// assert_eq!(value[0], 0x30); // a DER Ecdsa-Sig-Value
/// # let _ = len;
/// ```
///
/// A key whose algorithm draws nothing (RSASSA-PKCS1-v1_5) is not one of those: it takes
/// [`DeterministicKeySigner`]. Nor is a key that signs only a whole message (Ed25519, Ed448),
/// which takes [`OneShotKeySigner`].
///
/// ```compile_fail,E0277
/// # use bouncycastle_modexp::rsa::RSAPrivateKey;
/// # use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
/// # use bouncycastle_pkix::operator::{DeterministicKeySigner, KeySigner};
/// # use bouncycastle_rng::DefaultRNG;
/// fn signer(sk: &RSAPrivateKey<RSA2048_PKCS1_v1_5_SHA256>, rng: &mut DefaultRNG) {
///     let _ = KeySigner::new(sk, rng);
/// }
/// ```
///
/// ```compile_fail,E0277
/// # use bouncycastle_ec::ed25519::{Ed25519, Ed25519PrivateKey};
/// # use bouncycastle_pkix::operator::{KeySigner, OneShotKeySigner};
/// # use bouncycastle_rng::DefaultRNG;
/// fn signer(sk: &Ed25519PrivateKey, rng: &mut DefaultRNG, scratch: &mut [u8]) {
///     let _ = KeySigner::<Ed25519, _, 64>::new(sk, rng);
/// }
/// ```
pub struct KeySigner<'k, A, K, const SIG_LEN: usize>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: SigningKey<A, SIG_LEN> + 'k,
{
    signer: K::Signer<'k>,
    _algorithm: PhantomData<A>,
}

impl<'k, A, K, const SIG_LEN: usize> KeySigner<'k, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: SigningKey<A, SIG_LEN> + 'k,
{
    /// A signer over `sk`, drawing from `rng` whatever the algorithm needs, with the empty
    /// context (RFC 9881 Section 3; ECDSA has none).
    ///
    /// # Errors
    /// [`PKIXError::Signature`] if the key refuses to make a signer.
    pub fn new(sk: &'k K, rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        Self::with_context(sk, A::no_context(), rng)
    }

    /// A signer over `sk` with `context`.
    pub(crate) fn with_context(
        sk: &'k K,
        context: A::Context<'_>,
        rng: &mut dyn RNG,
    ) -> Result<Self, PKIXError> {
        Ok(KeySigner { signer: sk.create_signer(context, rng)?, _algorithm: PhantomData })
    }

    /// Over a signer `K` has handed out for `A` already.
    #[cfg(any(feature = "ecdsa", feature = "rsa"))]
    pub(crate) fn from_signer(signer: K::Signer<'k>) -> Self {
        KeySigner { signer, _algorithm: PhantomData }
    }
}

impl<'k, A, K, const SIG_LEN: usize> ContentSigner for KeySigner<'k, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: SigningKey<A, SIG_LEN> + 'k,
{
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        A::digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(digest_out::<A::Digest>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        A::algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        A::MAX_SIGNATURE_VALUE_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.signer.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        value_out::<A, SIG_LEN>(out, |signature| {
            self.signer.do_final_out(signature)?;
            Ok(())
        })
    }
}

/// Makes a signature with `sign` and writes its value to the front of `out`. A value that
/// is the signature as the key makes it is made in `out`.
pub(in crate::operator) fn value_out<A, const SIG_LEN: usize>(
    out: &mut [u8],
    sign: impl FnOnce(&mut [u8; SIG_LEN]) -> Result<(), PKIXError>,
) -> Result<usize, PKIXError>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
{
    if !A::VALUE_IS_SIGNATURE {
        return converted_value_out::<A, SIG_LEN>(out, sign);
    }
    let required = SIG_LEN;
    let value = out
        .first_chunk_mut::<SIG_LEN>()
        .ok_or_else(|| Error::new(ErrorKind::InsufficientSize { required }, 0))?;
    sign(value)?;
    Ok(SIG_LEN)
}

/// A signature whose value is another form of it: made here, then written in that form.
// Its own frame, so that the signature's octets are not room every signer's final takes.
#[inline(never)]
fn converted_value_out<A, const SIG_LEN: usize>(
    out: &mut [u8],
    sign: impl FnOnce(&mut [u8; SIG_LEN]) -> Result<(), PKIXError>,
) -> Result<usize, PKIXError>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
{
    let mut signature = [0u8; SIG_LEN];
    sign(&mut signature)?;
    A::signature_value_out(&signature, out)
}

/// A [`ContentSigner`] over a `core` deterministic signing key under `A`, for an algorithm
/// that draws nothing (RSASSA-PKCS1-v1_5) or a key used in its deterministic form: as
/// [`KeySigner`], without the RNG.
///
/// ```
/// use bouncycastle_ec::P256;
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_rng::DefaultRNG;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_pkix::operator::{ContentSigner, DeterministicKeySigner};
///
/// let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
/// let sign = || {
///     let mut signer = DeterministicKeySigner::new(&sk).unwrap();
///     signer.do_update(b"to be signed");
///     let mut value = [0u8; 80];
///     let len = signer.do_final_out(&mut value).unwrap();
///     (value, len)
/// };
/// assert_eq!(sign(), sign());
/// ```
///
/// An RSASSA-PKCS1-v1_5 key's signer:
///
/// ```
/// # use bouncycastle_modexp::rsa::RSAPrivateKey;
/// # use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PKCS1_v1_5_SHA256;
/// # use bouncycastle_pkix::operator::{DeterministicKeySigner, KeySigner};
/// # use bouncycastle_rng::DefaultRNG;
/// fn signer(sk: &RSAPrivateKey<RSA2048_PKCS1_v1_5_SHA256>, rng: &mut DefaultRNG) {
///     let _ = DeterministicKeySigner::new(sk);
/// }
/// ```
///
/// A key whose algorithm draws randomness, RSASSA-PSS with a salt among them, takes
/// [`KeySigner`], the second of these:
///
/// ```compile_fail,E0277
/// # use bouncycastle_modexp::rsa::RSAPrivateKey;
/// # use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
/// # use bouncycastle_pkix::operator::{DeterministicKeySigner, KeySigner};
/// # use bouncycastle_rng::DefaultRNG;
/// fn signer(sk: &RSAPrivateKey<RSA2048_PSS_SHA256>, rng: &mut DefaultRNG) {
///     let _ = DeterministicKeySigner::new(sk);
/// }
/// ```
///
/// ```
/// # use bouncycastle_modexp::rsa::RSAPrivateKey;
/// # use bouncycastle_modexp::rsa::rsa_2048::RSA2048_PSS_SHA256;
/// # use bouncycastle_pkix::operator::{DeterministicKeySigner, KeySigner};
/// # use bouncycastle_rng::DefaultRNG;
/// fn signer(sk: &RSAPrivateKey<RSA2048_PSS_SHA256>, rng: &mut DefaultRNG) {
///     let _ = KeySigner::new(sk, rng);
/// }
/// ```
pub struct DeterministicKeySigner<'k, A, K, const SIG_LEN: usize>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: DeterministicSigningKey<A, SIG_LEN> + 'k,
{
    signer: K::Signer<'k>,
    _algorithm: PhantomData<A>,
}

impl<'k, A, K, const SIG_LEN: usize> DeterministicKeySigner<'k, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: DeterministicSigningKey<A, SIG_LEN> + 'k,
{
    /// A signer over `sk`, with the empty context.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] if the key refuses to make a signer.
    pub fn new(sk: &'k K) -> Result<Self, PKIXError> {
        Ok(DeterministicKeySigner {
            signer: sk.create_signer_deterministic(A::no_context())?,
            _algorithm: PhantomData,
        })
    }

    /// Over a signer `K` has handed out for `A` already.
    #[cfg(feature = "rsa")]
    pub(crate) fn from_signer(signer: K::Signer<'k>) -> Self {
        DeterministicKeySigner { signer, _algorithm: PhantomData }
    }
}

impl<'k, A, K, const SIG_LEN: usize> ContentSigner for DeterministicKeySigner<'k, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: DeterministicSigningKey<A, SIG_LEN> + 'k,
{
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        A::digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(digest_out::<A::Digest>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        A::algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        A::MAX_SIGNATURE_VALUE_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.signer.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        value_out::<A, SIG_LEN>(out, |signature| {
            self.signer.do_final_out(signature)?;
            Ok(())
        })
    }
}

/// A [`ContentSigner`] over a key that signs a whole message and draws nothing, for an
/// algorithm that cannot take its message in pieces, as Ed25519 and Ed448 cannot: what is
/// signed is gathered in the caller's `scratch` and signed at the end, with the empty
/// context. `scratch` must hold everything the structure signs, a `TBSCertificate` or a
/// CMS signer's attributes; [`OneShotKeyVerifierProvider`](crate::operator::eddsa::OneShotKeyVerifierProvider)
/// has an example.
///
/// ```
/// # use bouncycastle_ec::ed25519::Ed25519PrivateKey;
/// # use bouncycastle_pkix::operator::{KeySigner, OneShotKeySigner};
/// # use bouncycastle_rng::DefaultRNG;
/// fn signer(sk: &Ed25519PrivateKey, rng: &mut DefaultRNG, scratch: &mut [u8]) {
///     let _ = OneShotKeySigner::new(sk, scratch);
/// }
/// ```
pub struct OneShotKeySigner<'k, 'b, A, K, const SIG_LEN: usize>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: DeterministicOneShotSigningKey<A, SIG_LEN>,
{
    sk: &'k K,
    message: Scratch<'b>,
    /// What has been given, which is more than `message` holds once it has overflowed.
    len: usize,
    _algorithm: PhantomData<A>,
}

impl<'k, 'b, A, K, const SIG_LEN: usize> OneShotKeySigner<'k, 'b, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: DeterministicOneShotSigningKey<A, SIG_LEN>,
{
    /// A signer over `sk` that gathers what it signs in `scratch`.
    pub fn new(sk: &'k K, scratch: &'b mut [u8]) -> Self {
        OneShotKeySigner { sk, message: Scratch::Fixed(scratch), len: 0, _algorithm: PhantomData }
    }

    /// As [`new`](Self::new), gathering what it signs at the front of a `Vec` that is
    /// lengthened as it needs: an empty one will do.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(sk: &'k K, scratch: &'b mut alloc::vec::Vec<u8>) -> Self {
        OneShotKeySigner { sk, message: Scratch::Growing(scratch), len: 0, _algorithm: PhantomData }
    }
}

impl<A, K, const SIG_LEN: usize> ContentSigner for OneShotKeySigner<'_, '_, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: DeterministicOneShotSigningKey<A, SIG_LEN>,
{
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        A::digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(digest_out::<A::Digest>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        A::algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        A::MAX_SIGNATURE_VALUE_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.message.reserve(self.len, data.len());
        let end = self.len.saturating_add(data.len());
        if let Some(to) = self.message.get_mut(self.len..end) {
            to.copy_from_slice(data);
        }
        self.len = end;
    }

    /// [`ErrorKind::InsufficientSize`] with what was needed if the scratch did not hold
    /// what was signed, or with the longest value's length if `out` is shorter than that,
    /// which is asked before signing.
    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        let required = self.len;
        let message = self
            .message
            .get(..required)
            .ok_or_else(|| Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        let required = A::MAX_SIGNATURE_VALUE_LEN;
        if out.len() < required {
            return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
        }
        value_out::<A, SIG_LEN>(out, |signature| {
            self.sk.sign_deterministic_out(message, A::no_context(), signature)?;
            Ok(())
        })
    }
}

/// A [`ContentSigner`] over a key that signs a whole message and draws from an RNG as it
/// does, for an algorithm that cannot take its message in pieces, as SLH-DSA cannot: as
/// [`OneShotKeySigner`], with the RNG. `scratch` must hold everything the structure signs;
/// [`SLHDSAKeyVerifierProvider`](crate::operator::slhdsa::SLHDSAKeyVerifierProvider) has an
/// example.
pub struct RandomizedOneShotKeySigner<'k, 'b, A, K, const SIG_LEN: usize>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: OneShotSigningKey<A, SIG_LEN>,
{
    sk: &'k K,
    rng: &'b mut dyn RNG,
    message: Scratch<'b>,
    /// What has been given, which is more than `message` holds once it has overflowed.
    len: usize,
    _algorithm: PhantomData<A>,
}

impl<'k, 'b, A, K, const SIG_LEN: usize> RandomizedOneShotKeySigner<'k, 'b, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: OneShotSigningKey<A, SIG_LEN>,
{
    /// A signer over `sk` that gathers what it signs in `scratch` and draws from `rng`
    /// when it signs.
    pub fn new(sk: &'k K, rng: &'b mut dyn RNG, scratch: &'b mut [u8]) -> Self {
        let message = Scratch::Fixed(scratch);
        RandomizedOneShotKeySigner { sk, rng, message, len: 0, _algorithm: PhantomData }
    }

    /// As [`new`](Self::new), gathering what it signs at the front of a `Vec` that is
    /// lengthened as it needs: an empty one will do.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        sk: &'k K,
        rng: &'b mut dyn RNG,
        scratch: &'b mut alloc::vec::Vec<u8>,
    ) -> Self {
        let message = Scratch::Growing(scratch);
        RandomizedOneShotKeySigner { sk, rng, message, len: 0, _algorithm: PhantomData }
    }
}

impl<A, K, const SIG_LEN: usize> ContentSigner for RandomizedOneShotKeySigner<'_, '_, A, K, SIG_LEN>
where
    A: PKIXSignatureAlgorithm<SIG_LEN>,
    K: OneShotSigningKey<A, SIG_LEN>,
{
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        A::digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(digest_out::<A::Digest>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        A::algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        A::MAX_SIGNATURE_VALUE_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.message.reserve(self.len, data.len());
        let end = self.len.saturating_add(data.len());
        if let Some(to) = self.message.get_mut(self.len..end) {
            to.copy_from_slice(data);
        }
        self.len = end;
    }

    /// [`ErrorKind::InsufficientSize`] with what was needed if the scratch did not hold
    /// what was signed, or with the longest value's length if `out` is shorter than that,
    /// which is asked before signing.
    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        let required = self.len;
        let message = self
            .message
            .get(..required)
            .ok_or_else(|| Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        let required = A::MAX_SIGNATURE_VALUE_LEN;
        if out.len() < required {
            return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
        }
        let mut signature = [0u8; SIG_LEN];
        self.sk.sign_out(message, A::no_context(), self.rng, &mut signature)?;
        A::signature_value_out(&signature, out)
    }
}

/// A [`ContentSigner`] over a `core` signing key whose signatures vary in length: as
/// [`KeySigner`], with the signature written as the value, at the length the key gave it.
/// [`VariableLengthKeyVerifierProvider`](crate::operator::VariableLengthKeyVerifierProvider)
/// verifies it.
pub struct VariableLengthKeySigner<'k, A, K, const MAX_SIG_LEN: usize>
where
    A: PKIXVariableLengthSignatureAlgorithm<MAX_SIG_LEN>,
    K: VariableLengthSigningKey<A, MAX_SIG_LEN> + 'k,
{
    signer: K::VariableLengthSigner<'k>,
    _algorithm: PhantomData<A>,
}

impl<'k, A, K, const MAX_SIG_LEN: usize> VariableLengthKeySigner<'k, A, K, MAX_SIG_LEN>
where
    A: PKIXVariableLengthSignatureAlgorithm<MAX_SIG_LEN>,
    K: VariableLengthSigningKey<A, MAX_SIG_LEN> + 'k,
{
    /// A signer over `sk`, drawing from `rng` whatever the algorithm needs, with
    /// [`no_context`](PKIXVariableLengthSignatureAlgorithm::no_context).
    ///
    /// # Errors
    /// [`PKIXError::Signature`] if the key refuses to make a signer.
    pub fn new(sk: &'k K, rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        let signer = sk.create_variable_length_signer(A::no_context(), rng)?;
        Ok(VariableLengthKeySigner { signer, _algorithm: PhantomData })
    }
}

impl<'k, A, K, const MAX_SIG_LEN: usize> ContentSigner
    for VariableLengthKeySigner<'k, A, K, MAX_SIG_LEN>
where
    A: PKIXVariableLengthSignatureAlgorithm<MAX_SIG_LEN>,
    K: VariableLengthSigningKey<A, MAX_SIG_LEN> + 'k,
{
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        A::digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(digest_out::<A::Digest>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        A::algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        MAX_SIG_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.signer.do_update(data);
    }

    /// [`ErrorKind::InsufficientSize`] with `MAX_SIG_LEN` if `out` is shorter than that, which
    /// is asked before signing. `out` is zeroized first, and is zero after an error.
    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out.fill(0);
        let to = out
            .get_mut(..MAX_SIG_LEN)
            .and_then(|to| <&mut [u8; MAX_SIG_LEN]>::try_from(to).ok())
            .ok_or_else(|| Error::new(ErrorKind::InsufficientSize { required: MAX_SIG_LEN }, 0))?;
        Ok(self.signer.do_final_out(to)?)
    }
}

/// A [`ContentSigner`] or a [`ContentVerifierProvider`] with its digest replaced by `H`: for
/// a CMS signer whose content digest is not the algorithm's default (RFC 9882 Section 3.3's
/// table for ML-DSA).
pub struct WithDigest<H, S>(S, PhantomData<H>);

impl<H, S> WithDigest<H, S>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
{
    /// `inner` with `H` as its digest.
    pub fn new(inner: S) -> Self {
        WithDigest(inner, PhantomData)
    }
}

impl<H, P: ContentVerifierProvider> ContentVerifierProvider for WithDigest<H, P>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
{
    type Verifier<'p>
        = P::Verifier<'p>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<Self::Verifier<'p>, PKIXError> {
        self.0.verifier(algorithm, value)
    }

    fn accepts_signed_as_read(&self) -> bool {
        self.0.accepts_signed_as_read()
    }

    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        digest_as::<H>(digest_algorithm, content, out)
    }
}

impl<H, P: OnePassVerifierProvider> OnePassVerifierProvider for WithDigest<H, P>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
{
    type OnePassVerifier<'p>
        = P::OnePassVerifier<'p>
    where
        Self: 'p;

    fn one_pass_verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self::OnePassVerifier<'p>, PKIXError> {
        self.0.one_pass_verifier(algorithm)
    }
}

impl<H, S: ContentSigner> ContentSigner for WithDigest<H, S>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
{
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        digest_identifier::<H>()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(digest_out::<H>(content, out))
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.0.algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        self.0.max_signature_value_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.0.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.0.do_final_out(out)
    }
}

/// Signs the DER of `to_sign` in one buffer: the encoding is written at the front of `out`
/// and streamed into `signer`, the signature value is written at the end of `out`, and the
/// two are returned, the front for the caller to encode the signed structure over (the
/// signed bytes are no longer needed) and the value to put in it. `out` must hold the
/// encoding plus [`max_signature_value_len`](ContentSigner::max_signature_value_len) octets.
///
/// # Errors
/// [`PKIXError::ASN1`] if `out` is too small or `to_sign` cannot be encoded, those of
/// [`ContentSigner::do_final_out`], and [`SignatureError::LengthError`] in a
/// [`PKIXError::Signature`] if the signer reports a value longer than the space it was
/// given.
pub fn sign_encoded<'o, S: ContentSigner>(
    to_sign: &impl Encode,
    mut signer: S,
    out: &'o mut [u8],
) -> Result<(&'o mut [u8], &'o [u8]), PKIXError> {
    // The value is staged at the end and the encoding written at the front; the two cannot
    // overlap, which is what the working-space requirement is for.
    let staging = out.len().saturating_sub(signer.max_signature_value_len());
    let (front, tail) = out.split_at_mut(staging);
    let len = encode_to_slice(to_sign, front)?.len();
    signer.do_update(front.get(..len).unwrap_or(&[]));
    let value_len = signer.do_final_out(tail)?;
    let value = tail.get(..value_len).ok_or(PKIXError::Signature(SignatureError::LengthError(
        "the signer reported a signature value longer than its buffer",
    )))?;
    Ok((front, value))
}

/// A buffer length that holds `to_sign` signed by `signer`, and what else the structure
/// around them takes, if that is no more than `rest`: the encoding and the signature
/// value's working space as [`sign_encoded`] wants them, then the signed structure.
#[cfg(feature = "alloc")]
pub(crate) fn signed_capacity<S: ContentSigner>(
    to_sign_len: usize,
    signer: &S,
    rest: usize,
) -> Result<usize, PKIXError> {
    let algorithm = signer.algorithm_identifier().encoded_len()?;
    let value = signer.max_signature_value_len();
    // Headers of the structure, of the BIT STRING and its unused-bits octet: 32 covers them.
    Ok(to_sign_len + algorithm + 2 * value + rest + 32)
}

/// What `write` writes into a buffer of `capacity` octets, as a `Vec` of its length.
#[cfg(feature = "alloc")]
pub(crate) fn written<E>(
    capacity: usize,
    write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
) -> Result<alloc::vec::Vec<u8>, E> {
    let mut out = alloc::vec![0u8; capacity];
    let len = write(&mut out)?;
    out.truncate(len);
    Ok(out)
}

/// Runs `write` over `out` zeroized first, and zeroizes it again if `write` fails: a
/// generator's contract that a refused signing leaves nothing (a staged signature value,
/// a partial structure) in the caller's buffer.
///
/// # Errors
/// Whatever `write` returns.
pub fn zeroized_on_error<E>(
    out: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<usize, E>,
) -> Result<usize, E> {
    out.fill(0);
    let result = write(out);
    if result.is_err() {
        out.fill(0);
    }
    result
}
