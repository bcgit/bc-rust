//! Pure SLH-DSA signatures as a certificate or a CMS structure carries them (RFC 9909, RFC
//! 9814): the verifier provider over a public key. H_msg covers the signature's randomizer
//! before the message, so the verifier is `core`'s signature-first one, made from the
//! signature value, and there is none for a value that comes after what is signed.
//! Signing reads the message twice, so a signer gathers it: a
//! [`RandomizedOneShotKeySigner`](crate::operator::RandomizedOneShotKeySigner), or a
//! [`OneShotKeySigner`](crate::operator::OneShotKeySigner) for the deterministic variant.
//!
//! # Memory Usage
//!
//! A verifier borrows the signature value and holds the H_msg state, 136 to 448 bytes on a
//! 64-bit target. The two signers above hold the signature as an array on the stack in
//! their final call before it is written out, 7,856 to 49,856 bytes by parameter set; a
//! key read as an `AnyPrivateKey` signs into the caller's buffer.
//!
//! HashSLH-DSA is not bound: RFC 9814 Section 6 has "SLH-DSA pre-hash mode is not specified
//! for use with the CMS SignedData", and a key under a pure identifier "is not permitted to
//! be used to generate or verify a signature identified by a HashSLH-DSA OID" (RFC 9909
//! Section 8).

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotSigningKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::{
    AlgorithmOID, HashAlgParams, HashOneShot, RNG, SignatureFirstVerifier,
};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle_pqc::slhdsa::{
    SLHDSA, SLHDSA_SHA2_128fParams, SLHDSA_SHA2_128sParams, SLHDSA_SHA2_192fParams,
    SLHDSA_SHA2_192sParams, SLHDSA_SHA2_256fParams, SLHDSA_SHA2_256sParams,
    SLHDSA_SHAKE_128fParams, SLHDSA_SHAKE_128sParams, SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192sParams, SLHDSA_SHAKE_256fParams, SLHDSA_SHAKE_256sParams, SLHDSAPrivateKey,
    SLHDSAPublicKey, SLHDSAVerifier, SignatureLen,
};

use crate::PKIXError;
use crate::asn1::{Error, ErrorKind};
use crate::operator::algorithms::SLHDSAParameterSet;
use crate::operator::{
    ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN, PKIXSignatureAlgorithm,
    PrivateKeyHandle, digest_as,
};
use crate::pkcs::PrivateKeyInfo;
use crate::pkcs::algorithms::PKCS8PrivateKey;
use crate::x509::algorithms::SubjectPublicKey;
use crate::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

/// `H(content)` into the front of `out`, when `digest_algorithm` names `H`: as
/// [`digest_as`], and for SHAKE128 and SHAKE256 only with the parameters absent (RFC 8702
/// Section 3.1: "The OID encoding MUST omit the parameters field").
fn digest_named<H: HashOneShot + HashAlgParams + AlgorithmOID>(
    digest_algorithm: &AlgorithmIdentifier<'_>,
    content: &[u8],
    out: &mut [u8; MAX_DIGEST_LEN],
) -> Result<usize, PKIXError> {
    let shake = H::OID_DER == SHAKE128::OID_DER || H::OID_DER == SHAKE256::OID_DER;
    if shake && digest_algorithm.parameters.is_some() {
        return Err(PKIXError::AlgorithmMismatch);
    }
    digest_as::<H>(digest_algorithm, content, out)
}

/// A [`ContentVerifierProvider`] over an SLH-DSA public key, serving the parameter set's
/// own identifier with absent parameters and nothing else. The signature value is the raw
/// signature (RFC 9909 Section 4), and the signed bytes are taken as they come.
///
/// The content digest a CMS signer may name is the one RFC 9814 Section 4 lists for the
/// parameter set ([`SLHDSAParameterSet::ContentDigest`]); another is served through
/// [`WithDigest`](crate::operator::WithDigest).
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_pkix::operator::slhdsa::SLHDSAKeyVerifierProvider;
/// use bouncycastle_pkix::operator::{
///     ContentSigner, ContentVerifier, ContentVerifierProvider, RandomizedOneShotKeySigner,
/// };
/// use bouncycastle_pqc::slhdsa::{SLHDSA_SHA2_128f_SIG_LEN, SLHDSA_SHA2_128fPrivateKey};
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = SLHDSA_SHA2_128fPrivateKey::generate(&mut rng).unwrap();
/// let mut message = [0u8; 64];
/// let mut signer = RandomizedOneShotKeySigner::new(&sk, &mut rng, &mut message);
/// signer.do_update(b"to be ");
/// signer.do_update(b"signed");
/// let algorithm = signer.algorithm_identifier();
/// let mut value = vec![0u8; SLHDSA_SHA2_128f_SIG_LEN];
/// let len = signer.do_final_out(&mut value).unwrap();
///
/// let provider = SLHDSAKeyVerifierProvider::new(&pk);
/// let mut verifier = provider.verifier(&algorithm, &value[..len]).unwrap();
/// verifier.do_update(b"to be signed");
/// verifier.do_verify_final().unwrap();
/// ```
///
/// It has no verifier of a value that comes after what is signed:
///
/// ```compile_fail,E0277
/// use bouncycastle_pkix::operator::OnePassVerifierProvider;
/// use bouncycastle_pkix::operator::slhdsa::SLHDSAKeyVerifierProvider;
/// use bouncycastle_pqc::slhdsa::SLHDSA_SHA2_128fParams;
///
/// fn one_pass<P: OnePassVerifierProvider>(_: &P) {}
/// fn of(provider: &SLHDSAKeyVerifierProvider<'_, SLHDSA_SHA2_128fParams>) {
///     one_pass(provider);
/// }
/// ```
pub struct SLHDSAKeyVerifierProvider<'k, P: SLHDSAParameterSet> {
    pk: &'k SLHDSAPublicKey<P>,
}

impl<'k, P: SLHDSAParameterSet> SLHDSAKeyVerifierProvider<'k, P> {
    /// A provider over `pk`.
    pub fn new(pk: &'k SLHDSAPublicKey<P>) -> Self {
        SLHDSAKeyVerifierProvider { pk }
    }
}

impl<P, const SIG_LEN: usize> ContentVerifierProvider for SLHDSAKeyVerifierProvider<'_, P>
where
    P: SLHDSAParameterSet<SigEncoded = [u8; SIG_LEN]> + SignatureLen<SIG_LEN>,
{
    type Verifier<'p>
        = SLHDSAKeyVerifier<'p, P>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<Self::Verifier<'p>, PKIXError> {
        SLHDSAKeyVerifier::new(self.pk, algorithm, value)
    }

    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        digest_named::<P::ContentDigest>(digest_algorithm, content, out)
    }
}

/// The [`ContentVerifier`] an [`SLHDSAKeyVerifierProvider`] hands out.
pub struct SLHDSAKeyVerifier<'k, P: SLHDSAParameterSet> {
    verifier: SLHDSAVerifier<'k, P>,
}

impl<'k, P: SLHDSAParameterSet> SLHDSAKeyVerifier<'k, P> {
    /// `pk`'s verifier of `value` with the empty context, when `algorithm` is the parameter
    /// set's with no parameters.
    fn new<const SIG_LEN: usize>(
        pk: &'k SLHDSAPublicKey<P>,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'k [u8],
    ) -> Result<Self, PKIXError>
    where
        P: SignatureLen<SIG_LEN>,
    {
        if *algorithm != AlgorithmIdentifier::new(P::ALGORITHM) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let verifier = pk.create_verifier_for(value, &[]).map_err(|e| match e {
            // The variant a value of the wrong length has under every other algorithm.
            SignatureError::LengthError(_) => {
                SignatureError::DecodingError("the signature value is not the algorithm's length")
            }
            e => e,
        })?;
        Ok(SLHDSAKeyVerifier { verifier })
    }
}

impl<P: SLHDSAParameterSet> ContentVerifier for SLHDSAKeyVerifier<'_, P> {
    fn do_update(&mut self, data: &[u8]) {
        self.verifier.do_update(data);
    }

    fn do_verify_final(self) -> Result<(), PKIXError> {
        Ok(self.verifier.do_verify_final()?)
    }
}

/// An SLH-DSA public key of whichever parameter set its `SubjectPublicKeyInfo` names.
#[allow(non_camel_case_types)]
pub(crate) enum AnySLHDSAPublicKey {
    SHA2_128s(SLHDSAPublicKey<SLHDSA_SHA2_128sParams>),
    SHA2_128f(SLHDSAPublicKey<SLHDSA_SHA2_128fParams>),
    SHA2_192s(SLHDSAPublicKey<SLHDSA_SHA2_192sParams>),
    SHA2_192f(SLHDSAPublicKey<SLHDSA_SHA2_192fParams>),
    SHA2_256s(SLHDSAPublicKey<SLHDSA_SHA2_256sParams>),
    SHA2_256f(SLHDSAPublicKey<SLHDSA_SHA2_256fParams>),
    SHAKE_128s(SLHDSAPublicKey<SLHDSA_SHAKE_128sParams>),
    SHAKE_128f(SLHDSAPublicKey<SLHDSA_SHAKE_128fParams>),
    SHAKE_192s(SLHDSAPublicKey<SLHDSA_SHAKE_192sParams>),
    SHAKE_192f(SLHDSAPublicKey<SLHDSA_SHAKE_192fParams>),
    SHAKE_256s(SLHDSAPublicKey<SLHDSA_SHAKE_256sParams>),
    SHAKE_256f(SLHDSAPublicKey<SLHDSA_SHAKE_256fParams>),
}

/// The verifier of one signature under an [`AnySLHDSAPublicKey`].
#[allow(non_camel_case_types)]
pub(crate) enum AnySLHDSAVerifier<'k> {
    SHA2_128s(SLHDSAKeyVerifier<'k, SLHDSA_SHA2_128sParams>),
    SHA2_128f(SLHDSAKeyVerifier<'k, SLHDSA_SHA2_128fParams>),
    SHA2_192s(SLHDSAKeyVerifier<'k, SLHDSA_SHA2_192sParams>),
    SHA2_192f(SLHDSAKeyVerifier<'k, SLHDSA_SHA2_192fParams>),
    SHA2_256s(SLHDSAKeyVerifier<'k, SLHDSA_SHA2_256sParams>),
    SHA2_256f(SLHDSAKeyVerifier<'k, SLHDSA_SHA2_256fParams>),
    SHAKE_128s(SLHDSAKeyVerifier<'k, SLHDSA_SHAKE_128sParams>),
    SHAKE_128f(SLHDSAKeyVerifier<'k, SLHDSA_SHAKE_128fParams>),
    SHAKE_192s(SLHDSAKeyVerifier<'k, SLHDSA_SHAKE_192sParams>),
    SHAKE_192f(SLHDSAKeyVerifier<'k, SLHDSA_SHAKE_192fParams>),
    SHAKE_256s(SLHDSAKeyVerifier<'k, SLHDSA_SHAKE_256sParams>),
    SHAKE_256f(SLHDSAKeyVerifier<'k, SLHDSA_SHAKE_256fParams>),
}

impl AnySLHDSAPublicKey {
    /// The key in `spki`, or `None` if its algorithm is not one of the twelve.
    pub(crate) fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Option<Result<Self, PKIXError>> {
        fn read<P: SLHDSAParameterSet>(
            spki: &SubjectPublicKeyInfo<'_>,
            wrap: fn(SLHDSAPublicKey<P>) -> AnySLHDSAPublicKey,
        ) -> Option<Result<AnySLHDSAPublicKey, PKIXError>>
        where
            SLHDSAPublicKey<P>: SubjectPublicKey,
        {
            (spki.algorithm.algorithm == P::ALGORITHM).then(|| spki.public_key().map(wrap))
        }
        read(spki, Self::SHA2_128s)
            .or_else(|| read(spki, Self::SHA2_128f))
            .or_else(|| read(spki, Self::SHA2_192s))
            .or_else(|| read(spki, Self::SHA2_192f))
            .or_else(|| read(spki, Self::SHA2_256s))
            .or_else(|| read(spki, Self::SHA2_256f))
            .or_else(|| read(spki, Self::SHAKE_128s))
            .or_else(|| read(spki, Self::SHAKE_128f))
            .or_else(|| read(spki, Self::SHAKE_192s))
            .or_else(|| read(spki, Self::SHAKE_192f))
            .or_else(|| read(spki, Self::SHAKE_256s))
            .or_else(|| read(spki, Self::SHAKE_256f))
    }

    /// The key's verifier of `value`, when `algorithm` is its parameter set's.
    pub(crate) fn verifier<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'k [u8],
    ) -> Result<AnySLHDSAVerifier<'k>, PKIXError> {
        type V<'k> = AnySLHDSAVerifier<'k>;
        Ok(match self {
            Self::SHA2_128s(key) => V::SHA2_128s(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHA2_128f(key) => V::SHA2_128f(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHA2_192s(key) => V::SHA2_192s(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHA2_192f(key) => V::SHA2_192f(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHA2_256s(key) => V::SHA2_256s(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHA2_256f(key) => V::SHA2_256f(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHAKE_128s(key) => V::SHAKE_128s(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHAKE_128f(key) => V::SHAKE_128f(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHAKE_192s(key) => V::SHAKE_192s(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHAKE_192f(key) => V::SHAKE_192f(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHAKE_256s(key) => V::SHAKE_256s(SLHDSAKeyVerifier::new(key, algorithm, value)?),
            Self::SHAKE_256f(key) => V::SHAKE_256f(SLHDSAKeyVerifier::new(key, algorithm, value)?),
        })
    }

    /// The length of the parameter set's tree hash, 𝑛, in octets.
    fn n(&self) -> usize {
        match self {
            Self::SHA2_128s(_) | Self::SHA2_128f(_) | Self::SHAKE_128s(_) | Self::SHAKE_128f(_) => {
                16
            }
            Self::SHA2_192s(_) | Self::SHA2_192f(_) | Self::SHAKE_192s(_) | Self::SHAKE_192f(_) => {
                24
            }
            Self::SHA2_256s(_) | Self::SHA2_256f(_) | Self::SHAKE_256s(_) | Self::SHAKE_256f(_) => {
                32
            }
        }
    }

    /// The digest of `content` a CMS signer with this key names, when it is SHA-256,
    /// SHA-384, SHA-512, SHAKE128 or SHAKE256 and long enough for the parameter set: "to
    /// ensure collision resistance, the identified hash function MUST produce a hash value
    /// that is at least twice the size of the hash function used in the SLH-DSA tree" (RFC
    /// 9814 Section 4).
    pub(crate) fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        /// `H`'s digest if it is long enough and named, `None` to try another.
        fn of<H: HashOneShot + HashAlgParams + AlgorithmOID>(
            n: usize,
            digest_algorithm: &AlgorithmIdentifier<'_>,
            content: &[u8],
            out: &mut [u8; MAX_DIGEST_LEN],
        ) -> Option<usize> {
            if H::OUTPUT_LEN < 2 * n {
                return None;
            }
            digest_named::<H>(digest_algorithm, content, out).ok()
        }
        let n = self.n();
        of::<SHA256>(n, digest_algorithm, content, out)
            .or_else(|| of::<SHA384>(n, digest_algorithm, content, out))
            .or_else(|| of::<SHA512>(n, digest_algorithm, content, out))
            .or_else(|| of::<SHAKE128>(n, digest_algorithm, content, out))
            .or_else(|| of::<SHAKE256>(n, digest_algorithm, content, out))
            .ok_or(PKIXError::AlgorithmMismatch)
    }
}

impl ContentVerifier for AnySLHDSAVerifier<'_> {
    fn do_update(&mut self, data: &[u8]) {
        match self {
            Self::SHA2_128s(verifier) => verifier.do_update(data),
            Self::SHA2_128f(verifier) => verifier.do_update(data),
            Self::SHA2_192s(verifier) => verifier.do_update(data),
            Self::SHA2_192f(verifier) => verifier.do_update(data),
            Self::SHA2_256s(verifier) => verifier.do_update(data),
            Self::SHA2_256f(verifier) => verifier.do_update(data),
            Self::SHAKE_128s(verifier) => verifier.do_update(data),
            Self::SHAKE_128f(verifier) => verifier.do_update(data),
            Self::SHAKE_192s(verifier) => verifier.do_update(data),
            Self::SHAKE_192f(verifier) => verifier.do_update(data),
            Self::SHAKE_256s(verifier) => verifier.do_update(data),
            Self::SHAKE_256f(verifier) => verifier.do_update(data),
        }
    }

    fn do_verify_final(self) -> Result<(), PKIXError> {
        match self {
            Self::SHA2_128s(verifier) => verifier.do_verify_final(),
            Self::SHA2_128f(verifier) => verifier.do_verify_final(),
            Self::SHA2_192s(verifier) => verifier.do_verify_final(),
            Self::SHA2_192f(verifier) => verifier.do_verify_final(),
            Self::SHA2_256s(verifier) => verifier.do_verify_final(),
            Self::SHA2_256f(verifier) => verifier.do_verify_final(),
            Self::SHAKE_128s(verifier) => verifier.do_verify_final(),
            Self::SHAKE_128f(verifier) => verifier.do_verify_final(),
            Self::SHAKE_192s(verifier) => verifier.do_verify_final(),
            Self::SHAKE_192f(verifier) => verifier.do_verify_final(),
            Self::SHAKE_256s(verifier) => verifier.do_verify_final(),
            Self::SHAKE_256f(verifier) => verifier.do_verify_final(),
        }
    }
}

/// An SLH-DSA private key of whichever parameter set its `PrivateKeyInfo` names.
#[allow(non_camel_case_types)]
pub(crate) enum AnySLHDSAPrivateKey {
    SHA2_128s(SLHDSAPrivateKey<SLHDSA_SHA2_128sParams>),
    SHA2_128f(SLHDSAPrivateKey<SLHDSA_SHA2_128fParams>),
    SHA2_192s(SLHDSAPrivateKey<SLHDSA_SHA2_192sParams>),
    SHA2_192f(SLHDSAPrivateKey<SLHDSA_SHA2_192fParams>),
    SHA2_256s(SLHDSAPrivateKey<SLHDSA_SHA2_256sParams>),
    SHA2_256f(SLHDSAPrivateKey<SLHDSA_SHA2_256fParams>),
    SHAKE_128s(SLHDSAPrivateKey<SLHDSA_SHAKE_128sParams>),
    SHAKE_128f(SLHDSAPrivateKey<SLHDSA_SHAKE_128fParams>),
    SHAKE_192s(SLHDSAPrivateKey<SLHDSA_SHAKE_192sParams>),
    SHAKE_192f(SLHDSAPrivateKey<SLHDSA_SHAKE_192fParams>),
    SHAKE_256s(SLHDSAPrivateKey<SLHDSA_SHAKE_256sParams>),
    SHAKE_256f(SLHDSAPrivateKey<SLHDSA_SHAKE_256fParams>),
}

/// The hedged signature of `message` with the empty context, written where it is to stay:
/// the value is the raw signature (RFC 9909 Section 4).
fn sign_whole_out<P, const SIG_LEN: usize>(
    key: &SLHDSAPrivateKey<P>,
    message: &[u8],
    rng: &mut dyn RNG,
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    P: SLHDSAParameterSet + SignatureLen<SIG_LEN>,
{
    let kind = ErrorKind::InsufficientSize { required: SIG_LEN };
    let out = out.first_chunk_mut::<SIG_LEN>().ok_or_else(|| Error::new(kind, 0))?;
    Ok(key.sign_out(message, SLHDSA::<P>::no_context(), rng, out)?)
}

impl AnySLHDSAPrivateKey {
    /// The key in `info`, or `None` if its algorithm is not one of the twelve.
    pub(crate) fn from_private_key_info(
        info: &PrivateKeyInfo<'_>,
    ) -> Option<Result<Self, PKIXError>> {
        fn read<P: SLHDSAParameterSet>(
            info: &PrivateKeyInfo<'_>,
            wrap: fn(SLHDSAPrivateKey<P>) -> AnySLHDSAPrivateKey,
        ) -> Option<Result<AnySLHDSAPrivateKey, PKIXError>>
        where
            SLHDSAPrivateKey<P>: PKCS8PrivateKey,
        {
            (info.private_key_algorithm.algorithm == P::ALGORITHM).then(|| info.key().map(wrap))
        }
        read(info, Self::SHA2_128s)
            .or_else(|| read(info, Self::SHA2_128f))
            .or_else(|| read(info, Self::SHA2_192s))
            .or_else(|| read(info, Self::SHA2_192f))
            .or_else(|| read(info, Self::SHA2_256s))
            .or_else(|| read(info, Self::SHA2_256f))
            .or_else(|| read(info, Self::SHAKE_128s))
            .or_else(|| read(info, Self::SHAKE_128f))
            .or_else(|| read(info, Self::SHAKE_192s))
            .or_else(|| read(info, Self::SHAKE_192f))
            .or_else(|| read(info, Self::SHAKE_256s))
            .or_else(|| read(info, Self::SHAKE_256f))
    }
}

/// The key signs under its parameter set's identifier alone, hedged.
impl PrivateKeyHandle for AnySLHDSAPrivateKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        fn id<P: SLHDSAParameterSet>(_: &SLHDSAPrivateKey<P>) -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier::new(P::ALGORITHM)
        }
        match self {
            Self::SHA2_128s(key) => id(key),
            Self::SHA2_128f(key) => id(key),
            Self::SHA2_192s(key) => id(key),
            Self::SHA2_192f(key) => id(key),
            Self::SHA2_256s(key) => id(key),
            Self::SHA2_256f(key) => id(key),
            Self::SHAKE_128s(key) => id(key),
            Self::SHAKE_128f(key) => id(key),
            Self::SHAKE_192s(key) => id(key),
            Self::SHAKE_192f(key) => id(key),
            Self::SHAKE_256s(key) => id(key),
            Self::SHAKE_256f(key) => id(key),
        }
    }

    fn max_signature_len(&self) -> usize {
        fn len<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize>(_: &SLHDSAPrivateKey<P>) -> usize {
            SIG_LEN
        }
        match self {
            Self::SHA2_128s(key) => len(key),
            Self::SHA2_128f(key) => len(key),
            Self::SHA2_192s(key) => len(key),
            Self::SHA2_192f(key) => len(key),
            Self::SHA2_256s(key) => len(key),
            Self::SHA2_256f(key) => len(key),
            Self::SHAKE_128s(key) => len(key),
            Self::SHAKE_128f(key) => len(key),
            Self::SHAKE_192s(key) => len(key),
            Self::SHAKE_192f(key) => len(key),
            Self::SHAKE_256s(key) => len(key),
            Self::SHAKE_256f(key) => len(key),
        }
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        if *algorithm != self.algorithm() {
            return Err(PKIXError::AlgorithmMismatch);
        }
        match self {
            Self::SHA2_128s(key) => sign_whole_out(key, message, rng, signature),
            Self::SHA2_128f(key) => sign_whole_out(key, message, rng, signature),
            Self::SHA2_192s(key) => sign_whole_out(key, message, rng, signature),
            Self::SHA2_192f(key) => sign_whole_out(key, message, rng, signature),
            Self::SHA2_256s(key) => sign_whole_out(key, message, rng, signature),
            Self::SHA2_256f(key) => sign_whole_out(key, message, rng, signature),
            Self::SHAKE_128s(key) => sign_whole_out(key, message, rng, signature),
            Self::SHAKE_128f(key) => sign_whole_out(key, message, rng, signature),
            Self::SHAKE_192s(key) => sign_whole_out(key, message, rng, signature),
            Self::SHAKE_192f(key) => sign_whole_out(key, message, rng, signature),
            Self::SHAKE_256s(key) => sign_whole_out(key, message, rng, signature),
            Self::SHAKE_256f(key) => sign_whole_out(key, message, rng, signature),
        }
    }
}

/// As the key's own type prints it.
impl core::fmt::Debug for AnySLHDSAPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SHA2_128s(key) => key.fmt(f),
            Self::SHA2_128f(key) => key.fmt(f),
            Self::SHA2_192s(key) => key.fmt(f),
            Self::SHA2_192f(key) => key.fmt(f),
            Self::SHA2_256s(key) => key.fmt(f),
            Self::SHA2_256f(key) => key.fmt(f),
            Self::SHAKE_128s(key) => key.fmt(f),
            Self::SHAKE_128f(key) => key.fmt(f),
            Self::SHAKE_192s(key) => key.fmt(f),
            Self::SHAKE_192f(key) => key.fmt(f),
            Self::SHAKE_256s(key) => key.fmt(f),
            Self::SHAKE_256f(key) => key.fmt(f),
        }
    }
}
