//! Ed25519 and Ed448 signatures as a certificate or a CMS structure carries them (RFC 8410,
//! RFC 8419): the verifier provider over a public key. EdDSA's hash covers part of the
//! signature before the message, so its verifier is `core`'s signature-first one, made from
//! the signature value; a signer is a
//! [`OneShotKeySigner`](crate::operator::OneShotKeySigner).

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::SignatureFirstVerifyingKey;
use bouncycastle_core::traits::{HashOneShot, SignatureFirstVerifier};
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_ec::ed448::{Ed448PublicKey, Ed448Verifier};
use bouncycastle_ec::ed25519::{Ed25519PublicKey, Ed25519Verifier};

use crate::PKIXError;
use crate::asn1::{Any, OID};
use crate::operator::oid::{ID_SHAKE256, ID_SHAKE256_LEN};
use crate::operator::{ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN, digest_as};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, oid};

mod sealed {
    pub trait Sealed {}
}

/// An EdDSA public key as [`OneShotKeyVerifierProvider`] uses it: [`Ed25519PublicKey`] or
/// [`Ed448PublicKey`].
pub trait EdDSAPublicKey: sealed::Sealed {
    /// The key's algorithm, which names its signatures too, with no parameters (RFC 8410
    /// Section 3).
    const ALGORITHM: OID<'static>;

    /// The key's verifier of one signature.
    type Verifier<'k>
    where
        Self: 'k;

    /// A verifier of `signature`, with the empty context.
    ///
    /// # Errors
    /// [`SignatureError::LengthError`] if `signature` is not the algorithm's length.
    fn verifier_for<'k>(
        &'k self,
        signature: &'k [u8],
    ) -> Result<Self::Verifier<'k>, SignatureError>;

    /// Gives `verifier` the next signed bytes.
    fn update(verifier: &mut Self::Verifier<'_>, data: &[u8]);

    /// Checks the signature `verifier` was made for.
    ///
    /// # Errors
    /// [`SignatureError::SignatureVerificationFailed`] if it does not verify.
    fn finish(verifier: Self::Verifier<'_>) -> Result<(), SignatureError>;

    /// The digest of `content` a CMS signer with this key put in its message-digest
    /// attribute, when `digest_algorithm` names the key's digest (RFC 8419 Section 2.3).
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if it names another.
    fn content_digest_out(
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError>;
}

impl sealed::Sealed for Ed25519PublicKey {}
/// "When signing with Ed25519, the message digest algorithm MUST be SHA-512" (RFC 8419
/// Section 2.3). Its identifier is accepted with NULL parameters as well as with none, as
/// [`digest_as`] accepts every SHA-2 identifier, though a signer's "algorithm parameters
/// field MUST be absent" (Section 3.1).
impl EdDSAPublicKey for Ed25519PublicKey {
    const ALGORITHM: OID<'static> = oid::ID_ED25519;
    type Verifier<'k> = Ed25519Verifier<'k>;

    fn verifier_for<'k>(
        &'k self,
        signature: &'k [u8],
    ) -> Result<Self::Verifier<'k>, SignatureError> {
        self.create_verifier_for(signature, ())
    }

    fn update(verifier: &mut Self::Verifier<'_>, data: &[u8]) {
        verifier.do_update(data);
    }

    fn finish(verifier: Self::Verifier<'_>) -> Result<(), SignatureError> {
        verifier.do_verify_final()
    }

    fn content_digest_out(
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        digest_as::<SHA512>(digest_algorithm, content, out)
    }
}

impl sealed::Sealed for Ed448PublicKey {}
/// "When signing with Ed448, the message digest algorithm MUST be SHAKE256 \[FIPS202\] with
/// a 512-bit output value" (RFC 8419 Section 2.3), named as [`shake256_512_as`] accepts.
impl EdDSAPublicKey for Ed448PublicKey {
    const ALGORITHM: OID<'static> = oid::ID_ED448;
    type Verifier<'k> = Ed448Verifier<'k>;

    fn verifier_for<'k>(
        &'k self,
        signature: &'k [u8],
    ) -> Result<Self::Verifier<'k>, SignatureError> {
        self.create_verifier_for(signature, &[])
    }

    fn update(verifier: &mut Self::Verifier<'_>, data: &[u8]) {
        verifier.do_update(data);
    }

    fn finish(verifier: Self::Verifier<'_>) -> Result<(), SignatureError> {
        verifier.do_verify_final()
    }

    fn content_digest_out(
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        shake256_512_as(digest_algorithm, content, out)
    }
}

/// The DER of `INTEGER 512`, `id-shake256-len`'s parameter for a 512-bit output.
const LEN_512: [u8; 4] = [0x02, 0x02, 0x02, 0x00];

/// `id-shake256-len` with the parameter 512: what a CMS signer with signed attributes names
/// as its digest algorithm "When signing with Ed448" (RFC 8419 Section 3.1).
pub fn shake256_len_512() -> AlgorithmIdentifier<'static> {
    let mut identifier = AlgorithmIdentifier::new(ID_SHAKE256_LEN);
    // The constant is one DER value.
    identifier.parameters = Any::from_der(&LEN_512).ok().map(AlgorithmParameters::Unknown);
    identifier
}

/// SHAKE256 with a 512-bit output over `content` into `out`, when `digest_algorithm` names
/// it either way RFC 8419 Section 2.3 gives: as `id-shake256-len`, whose "parameter MUST
/// contain 512, encoded as a positive integer value", or as `id-shake256`, whose
/// "parameters MUST be absent". A signer with signed attributes is to use the first
/// (Section 3.1); one that used the second is not refused for it.
///
/// # Errors
/// [`PKIXError::AlgorithmMismatch`] if `digest_algorithm` is neither.
pub fn shake256_512_as(
    digest_algorithm: &AlgorithmIdentifier<'_>,
    content: &[u8],
    out: &mut [u8; MAX_DIGEST_LEN],
) -> Result<usize, PKIXError> {
    let named = match &digest_algorithm.parameters {
        None => digest_algorithm.algorithm == ID_SHAKE256,
        Some(AlgorithmParameters::Unknown(length)) => {
            digest_algorithm.algorithm == ID_SHAKE256_LEN && length.raw() == LEN_512
        }
        Some(_) => false,
    };
    if !named {
        return Err(PKIXError::AlgorithmMismatch);
    }
    Ok(SHAKE256::hash_out(content, out))
}

/// A [`ContentVerifierProvider`] over an Ed25519 or an Ed448 public key, serving the key's
/// own identifier with absent parameters and nothing else. The signature value is the raw
/// signature (RFC 8410 Section 6), and the signed bytes are taken as they come.
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_ec::ed25519::Ed25519PrivateKey;
/// use bouncycastle_pkix::operator::eddsa::OneShotKeyVerifierProvider;
/// use bouncycastle_pkix::operator::{
///     ContentSigner, ContentVerifier, ContentVerifierProvider, OneShotKeySigner,
/// };
/// use bouncycastle_rng::DefaultRNG;
///
/// let (pk, sk) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
/// let mut message = [0u8; 64];
/// let mut signer = OneShotKeySigner::new(&sk, &mut message);
/// signer.do_update(b"to be ");
/// signer.do_update(b"signed");
/// let algorithm = signer.algorithm_identifier();
/// let mut value = [0u8; 64];
/// let len = signer.do_final_out(&mut value).unwrap();
///
/// let provider = OneShotKeyVerifierProvider::new(&pk);
/// let mut verifier = provider.verifier(&algorithm, &value[..len]).unwrap();
/// verifier.do_update(b"to be signed");
/// verifier.do_verify_final().unwrap();
/// ```
///
/// It has no verifier of a value that comes after what is signed:
///
/// ```compile_fail,E0277
/// use bouncycastle_ec::ed25519::Ed25519PublicKey;
/// use bouncycastle_pkix::operator::OnePassVerifierProvider;
/// use bouncycastle_pkix::operator::eddsa::OneShotKeyVerifierProvider;
///
/// fn one_pass<P: OnePassVerifierProvider>(_: &P) {}
/// fn of(provider: &OneShotKeyVerifierProvider<'_, Ed25519PublicKey>) {
///     one_pass(provider);
/// }
/// ```
pub struct OneShotKeyVerifierProvider<'k, K: EdDSAPublicKey> {
    pk: &'k K,
}

impl<'k, K: EdDSAPublicKey> OneShotKeyVerifierProvider<'k, K> {
    /// A provider over `pk`.
    pub fn new(pk: &'k K) -> Self {
        OneShotKeyVerifierProvider { pk }
    }
}

impl<'k, K: EdDSAPublicKey> ContentVerifierProvider for OneShotKeyVerifierProvider<'k, K> {
    type Verifier<'p>
        = OneShotKeyVerifier<'p, K>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<Self::Verifier<'p>, PKIXError> {
        OneShotKeyVerifier::new(self.pk, algorithm, value)
    }

    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        K::content_digest_out(digest_algorithm, content, out)
    }
}

/// The [`ContentVerifier`] an [`OneShotKeyVerifierProvider`] hands out.
pub struct OneShotKeyVerifier<'k, K: EdDSAPublicKey + 'k> {
    verifier: K::Verifier<'k>,
}

impl<'k, K: EdDSAPublicKey> OneShotKeyVerifier<'k, K> {
    /// `pk`'s verifier of `value`, when `algorithm` is the key's with no parameters.
    pub(crate) fn new(
        pk: &'k K,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'k [u8],
    ) -> Result<Self, PKIXError> {
        if *algorithm != AlgorithmIdentifier::new(K::ALGORITHM) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        // The variant a value of the wrong length has under every other algorithm.
        let verifier = pk.verifier_for(value).map_err(|_| {
            SignatureError::DecodingError("the signature value is not the algorithm's length")
        })?;
        Ok(OneShotKeyVerifier { verifier })
    }
}

impl<K: EdDSAPublicKey> ContentVerifier for OneShotKeyVerifier<'_, K> {
    fn do_update(&mut self, data: &[u8]) {
        K::update(&mut self.verifier, data);
    }

    fn do_verify_final(self) -> Result<(), PKIXError> {
        Ok(K::finish(self.verifier)?)
    }
}
