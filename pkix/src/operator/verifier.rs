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
use crate::asn1::{Config, ImplicitSets, Oid, is_der_form_with, write_der_form_with};
use crate::operator::{InputAeadDecryptorProvider, PkixSignatureAlgorithm};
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

/// Checks `value` over `signed`, the encoding as it was read of a value whose signature is
/// "computed upon the ASN.1 DER encoded" form (RFC 5280 Section 4.1.1.3). One that was read
/// in another encoding is verified over its DER form, as
/// [`write_der_form`](crate::asn1::write_der_form) has it, with `sets` naming its SETs
/// under IMPLICIT tags. If
/// that fails and the provider accepts it
/// ([`accepts_signed_as_read`](ContentVerifierProvider::accepts_signed_as_read)), it is
/// verified over the encoding as it is, which is what a signer that did not write DER and
/// signed what it wrote has signed.
pub(crate) fn verify_signed<P: ContentVerifierProvider>(
    provider: &P,
    algorithm: &AlgorithmIdentifier<'_>,
    signed: &[u8],
    sets: ImplicitSets<'_>,
    value: &[u8],
) -> Result<(), PkixError> {
    if !is_der_form_with(signed, &Config::BER, sets) {
        let mut verifier = provider.verifier(algorithm)?;
        let written =
            write_der_form_with(signed, &Config::BER, sets, &mut |piece| verifier.do_update(piece));
        let over_der =
            written.map_err(PkixError::from).and_then(|()| verifier.do_verify_final(value));
        if over_der.is_ok() || !provider.accepts_signed_as_read() {
            return over_der;
        }
    }
    let mut verifier = provider.verifier(algorithm)?;
    verifier.do_update(signed);
    verifier.do_verify_final(value)
}

/// Checks `value` over an encoding that is made of pieces, as [`verify_signed`] does over
/// one that is whole: over `write_der`, its DER form, unless `der` says it is in it as
/// read, and failing that, if `as_read`, over `write_as_read`.
pub(crate) fn verify_pieces<V: ContentVerifier>(
    verifier: &dyn Fn() -> Result<V, PkixError>,
    as_read: bool,
    der: bool,
    write_der: &dyn Fn(&mut dyn FnMut(&[u8])) -> Result<(), crate::asn1::Error>,
    write_as_read: &dyn Fn(&mut dyn FnMut(&[u8])),
    value: &[u8],
) -> Result<(), PkixError> {
    if !der {
        let mut over = verifier()?;
        let written = write_der(&mut |piece| over.do_update(piece));
        let over_der = written.map_err(PkixError::from).and_then(|()| over.do_verify_final(value));
        if over_der.is_ok() || !as_read {
            return over_der;
        }
    }
    let mut over = verifier()?;
    write_as_read(&mut |piece| over.do_update(piece));
    over.do_verify_final(value)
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

    /// Whether a signature that does not verify over the DER form of a value that was read
    /// in another encoding is also checked over the encoding as it was read: for a signer
    /// that signed what it wrote, which was not DER. Not unless the provider says so;
    /// [`AcceptAsRead`] makes any provider say so.
    fn accepts_signed_as_read(&self) -> bool {
        false
    }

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

/// A [`ContentVerifierProvider`] or an
/// [`InputAeadDecryptorProvider`](crate::operator::InputAeadDecryptorProvider) that also
/// accepts a signature or a tag over a value's encoding as it was read, when that is not
/// DER and the check over its DER form has failed. A certificate's signature is "computed
/// upon the ASN.1 DER encoded tbsCertificate" (RFC 5280 Section 4.1.1.3), and a CMS
/// signer's over "the complete DER encoding of the SignedAttrs value" (RFC 5652 Section
/// 5.4); some signers sign what they wrote in another encoding, and this is for reading
/// what they made.
///
/// The cost is a second attempt, over octets the sender chose the encoding of. A piece at
/// a time, an authenticated-enveloped-data message has one attempt, which is the DER form.
pub struct AcceptAsRead<P>(P);

impl<P> AcceptAsRead<P> {
    /// `inner`, accepting what was signed or authenticated as it was read.
    pub fn new(inner: P) -> Self {
        AcceptAsRead(inner)
    }
}

impl<P: ContentVerifierProvider> ContentVerifierProvider for AcceptAsRead<P> {
    type Verifier<'p>
        = P::Verifier<'p>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self::Verifier<'p>, PkixError> {
        self.0.verifier(algorithm)
    }

    fn accepts_signed_as_read(&self) -> bool {
        true
    }

    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError> {
        self.0.content_digest_out(digest_algorithm, content, out)
    }
}

#[cfg(feature = "mac")]
impl<P: crate::operator::mac::MacVerifierProvider> crate::operator::mac::MacVerifierProvider
    for AcceptAsRead<P>
{
    type Verifier<'p>
        = P::Verifier<'p>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self::Verifier<'p>, PkixError> {
        self.0.verifier(algorithm)
    }

    fn accepts_authenticated_as_read(&self) -> bool {
        true
    }
}

impl<P: InputAeadDecryptorProvider> InputAeadDecryptorProvider for AcceptAsRead<P> {
    type Decryptor<'k>
        = P::Decryptor<'k>
    where
        Self: 'k;

    fn get<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &'k [u8],
    ) -> Result<Self::Decryptor<'k>, PkixError> {
        self.0.get(algorithm, key)
    }

    fn accepts_aad_as_read(&self) -> bool {
        true
    }

    type StreamKey = P::StreamKey;

    fn stream_key(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<Self::StreamKey, PkixError> {
        self.0.stream_key(algorithm, key)
    }
}
