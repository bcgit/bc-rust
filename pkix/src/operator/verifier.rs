//! What a certificate or CMS relying party verifies with: a [`ContentVerifierProvider`]
//! hands out a [`ContentVerifier`] for the algorithm a structure names, or refuses it, and
//! the verifier takes the signed bytes and checks the encoded signature value against
//! them. [`KeyVerifierProvider`] is one over any of `core`'s verifying keys, serving its
//! algorithm alone; a provider that holds several keys, or dispatches on the identifier,
//! implements the trait itself.

use core::marker::PhantomData;

use bouncycastle_core::signature_key::VerifyingKey;
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot, SignatureVerifier};

use crate::PkixError;
use crate::asn1::Oid;
use crate::operator::PkixSignatureAlgorithm;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// A verifier for one signature: the signed bytes are streamed in and the signature value
/// is checked at the end, in the form the structure carries (RFC 5758's DER
/// `Ecdsa-Sig-Value`, RFC 9881's raw ML-DSA signature).
pub trait ContentVerifier {
    /// Takes the next signed bytes.
    fn do_update(&mut self, data: &[u8]);

    /// Checks `value`, the signature value's octets, over the bytes taken so far.
    ///
    /// # Errors
    /// [`PkixError::Signature`] when the value is not the algorithm's form or does not
    /// verify.
    fn do_verify_final(self, value: &[u8]) -> Result<(), PkixError>;
}

/// A source of [`ContentVerifier`]s, asked for one by the `AlgorithmIdentifier` a
/// structure names.
pub trait ContentVerifierProvider {
    /// The verifier handed out.
    type Verifier<'p>: ContentVerifier
    where
        Self: 'p;

    /// A verifier for `algorithm`.
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`] if this provider does not verify `algorithm`, and
    /// [`PkixError::Signature`] if the key refuses to make a verifier.
    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self::Verifier<'p>, PkixError>;

    /// Computes the digest of `content` that a CMS signer naming `digest_algorithm` put in
    /// its message-digest attribute, into the front of `out`, and returns its length:
    /// [`SignedData::verify_signer`](crate::cms::SignedData::verify_signer) asks the
    /// provider, so the provider decides which digests a signer may use with its key. One
    /// that expects a single digest `H` returns [`digest_as::<H>`](digest_as).
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`] if the provider does not accept `digest_algorithm`.
    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError>;
}

/// The longest digest [`ContentVerifierProvider::content_digest_out`] writes.
pub const MAX_DIGEST_LEN: usize = 64;

/// `H(content)` into the front of `out`, when `digest_algorithm` is `H`'s identifier with
/// absent or NULL parameters (RFC 5754 Section 2: the parameters "SHOULD be omitted" and
/// "implementations MUST accept both NULL and absent").
///
/// # Errors
/// [`PkixError::AlgorithmMismatch`] if `digest_algorithm` is another.
pub fn digest_as<H: HashOneShot + HashAlgParams + AlgorithmOID>(
    digest_algorithm: &AlgorithmIdentifier<'_>,
    content: &[u8],
    out: &mut [u8; MAX_DIGEST_LEN],
) -> Result<usize, PkixError> {
    const { assert!(H::OUTPUT_LEN <= MAX_DIGEST_LEN, "a digest longer than MAX_DIGEST_LEN") };
    // `AlgorithmOID::OID_DER` is the whole TLV, whose contents follow a one-byte tag and,
    // for every hash here, a one-byte length.
    let named = Oid::new(H::OID_DER.get(2..).unwrap_or(&[]))
        .is_ok_and(|oid| digest_algorithm.algorithm == oid);
    let parameters_ok =
        matches!(digest_algorithm.parameters, None | Some(AlgorithmParameters::Null(_)));
    if !named || !parameters_ok {
        return Err(PkixError::AlgorithmMismatch);
    }
    Ok(H::hash_out(content, out))
}

/// A [`ContentVerifierProvider`] over a `core` verifying key under `A`, serving what
/// [`A::is_identified_by`](PkixSignatureAlgorithm::is_identified_by) accepts and nothing else.
///
/// ```
/// use bouncycastle_ec::P256;
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_rng::DefaultRNG;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_pkix::operator::{ContentSigner, ContentVerifier, ContentVerifierProvider, KeySigner, KeyVerifierProvider};
/// use bouncycastle_pkix::PkixError;
/// use bouncycastle_pkix::x509::{AlgorithmIdentifier, oid};
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
/// let mut signer = KeySigner::new(&sk, &mut rng).unwrap();
/// signer.do_update(b"to be signed");
/// let mut value = [0u8; 80];
/// let len = signer.do_final_out(&mut value).unwrap();
///
/// let provider = KeyVerifierProvider::new(&pk);
/// let mut verifier = provider.verifier(&AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA256)).unwrap();
/// verifier.do_update(b"to be signed");
/// verifier.do_verify_final(&value[..len]).unwrap();
///
/// // Another algorithm is refused before any key work.
/// assert!(matches!(
///     provider.verifier(&AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA384)),
///     Err(PkixError::AlgorithmMismatch)
/// ));
/// ```
pub struct KeyVerifierProvider<'k, A, K, const SIG_LEN: usize>
where
    A: PkixSignatureAlgorithm<SIG_LEN>,
    K: VerifyingKey<A, SIG_LEN> + 'k,
{
    pk: &'k K,
    _algorithm: PhantomData<A>,
}

impl<'k, A, K, const SIG_LEN: usize> KeyVerifierProvider<'k, A, K, SIG_LEN>
where
    A: PkixSignatureAlgorithm<SIG_LEN>,
    K: VerifyingKey<A, SIG_LEN> + 'k,
{
    /// A provider over `pk`.
    pub fn new(pk: &'k K) -> Self {
        KeyVerifierProvider { pk, _algorithm: PhantomData }
    }
}

impl<'k, A, K, const SIG_LEN: usize> ContentVerifierProvider
    for KeyVerifierProvider<'k, A, K, SIG_LEN>
where
    A: PkixSignatureAlgorithm<SIG_LEN>,
    K: VerifyingKey<A, SIG_LEN> + 'k,
{
    type Verifier<'p>
        = KeyVerifier<'k, A, K, SIG_LEN>
    where
        Self: 'p;

    /// The key's verifier with the empty context (RFC 9881 Section 3; ECDSA has none),
    /// when `algorithm` identifies `A`.
    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self::Verifier<'p>, PkixError> {
        if !A::is_identified_by(algorithm) {
            return Err(PkixError::AlgorithmMismatch);
        }
        Ok(KeyVerifier {
            verifier: self.pk.create_verifier(A::no_context())?,
            _algorithm: PhantomData,
        })
    }

    /// The algorithm's digest: for ECDSA and RSA the signature's own hash, for ML-DSA
    /// SHA-512.
    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError> {
        digest_as::<A::Digest>(digest_algorithm, content, out)
    }
}

/// The [`ContentVerifier`] a [`KeyVerifierProvider`] hands out: the key's verifier worker,
/// with the value read into `A`'s `SIG_LEN`-byte form at the end.
pub struct KeyVerifier<'k, A, K, const SIG_LEN: usize>
where
    A: PkixSignatureAlgorithm<SIG_LEN>,
    K: VerifyingKey<A, SIG_LEN> + 'k,
{
    verifier: K::Verifier<'k>,
    _algorithm: PhantomData<A>,
}

impl<'k, A, K, const SIG_LEN: usize> ContentVerifier for KeyVerifier<'k, A, K, SIG_LEN>
where
    A: PkixSignatureAlgorithm<SIG_LEN>,
    K: VerifyingKey<A, SIG_LEN> + 'k,
{
    fn do_update(&mut self, data: &[u8]) {
        self.verifier.do_update(data);
    }

    fn do_verify_final(self, value: &[u8]) -> Result<(), PkixError> {
        let mut signature = [0u8; SIG_LEN];
        A::signature_from_value(value, &mut signature)?;
        self.verifier.do_verify_final(&signature)?;
        Ok(())
    }
}
