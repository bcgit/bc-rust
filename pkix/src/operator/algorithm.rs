//! A signature algorithm as a certificate or CMS structure names it.

use bouncycastle_core::signature_key::SignatureAlgorithm;
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};

use crate::PKIXError;
use crate::asn1::OID;
use crate::x509::AlgorithmIdentifier;

/// A signature algorithm as a certificate names it: its `AlgorithmIdentifier`, the form its
/// signature takes in the `signatureValue` BIT STRING, converted to and from the
/// `SIG_LEN`-byte signature the key produces, and the digest a CMS signer pairs with it.
///
/// Implemented in [`crate::operator::algorithms`] for the workspace's algorithms; a caller binds
/// another algorithm by implementing it.
pub trait PKIXSignatureAlgorithm<const SIG_LEN: usize>: SignatureAlgorithm {
    /// The digest a CMS signer computes over the content by default: for ECDSA the
    /// signature's own hash, for ML-DSA SHA-512, which RFC 9882 Section 3.3 says "MUST be
    /// supported" and names for the case without signed attributes.
    type Digest: HashOneShot + HashAlgParams + AlgorithmOID;

    /// The algorithm's identifier.
    const ALGORITHM: OID<'static>;

    /// The most octets a signature value takes: the working space a generator reserves for
    /// it.
    const MAX_SIGNATURE_VALUE_LEN: usize;

    /// Whether the signature value is the key's `SIG_LEN` octets as they stand (EdDSA,
    /// ML-DSA, RSA), and not a form of them (ECDSA's DER). Such a signature is made where
    /// its value goes and verified where its value is, with no copy of it between: an
    /// ML-DSA-87 signature is 4627 octets.
    const VALUE_IS_SIGNATURE: bool = false;

    /// Writes the signature value's octets for `signature` into the front of `out` and returns
    /// their length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) if `out`
    /// is shorter than [`MAX_SIGNATURE_VALUE_LEN`](Self::MAX_SIGNATURE_VALUE_LEN).
    fn signature_value_out(signature: &[u8; SIG_LEN], out: &mut [u8]) -> Result<usize, PKIXError>;

    /// Reads a signature value back into the key's form, into `out`, and returns `SIG_LEN`.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] with
    /// [`SignatureError::DecodingError`](bouncycastle_core::errors::SignatureError::DecodingError)
    /// if `value` is not a signature of this algorithm.
    fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError>;

    /// The context a certificate or CMS signature is made with: none (ECDSA takes no context;
    /// ML-DSA's is empty, RFC 9881 Section 3), and for SM2, whose context is the signer's
    /// identifier, the default one.
    fn no_context<'c>() -> Self::Context<'c>;

    /// The `AlgorithmIdentifier` a signer writes: as provided, the OID with no parameters,
    /// which is what RFC 5758 Section 3.2 and RFC 9881 Section 2 require of ECDSA and ML-DSA.
    fn algorithm_identifier() -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(Self::ALGORITHM)
    }

    /// What a CMS signer under this algorithm names as its digest algorithm:
    /// [`Digest`](Self::Digest)'s identifier with absent parameters, unless the algorithm's
    /// conventions give another.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the digest's OID is not a valid object identifier.
    fn digest_algorithm_identifier() -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        crate::operator::digest_identifier::<Self::Digest>()
    }

    /// Whether `algorithm` names this algorithm to a verifier: as provided, only
    /// [`algorithm_identifier`](Self::algorithm_identifier) does. An algorithm whose
    /// specification has a verifier accept more than one form overrides it.
    fn is_identified_by(algorithm: &AlgorithmIdentifier<'_>) -> bool {
        *algorithm == Self::algorithm_identifier()
    }
}

/// A signature algorithm whose signatures vary in length, as a certificate names it: its
/// `AlgorithmIdentifier` and the digest a CMS signer pairs with it. The `signatureValue` is
/// the signature as the key writes it, of at most `MAX_SIG_LEN` bytes, so there is nothing to
/// convert; an algorithm whose value has a form of its own is a [`PKIXSignatureAlgorithm`].
pub trait PKIXVariableLengthSignatureAlgorithm<const MAX_SIG_LEN: usize>:
    SignatureAlgorithm
{
    /// The digest a CMS signer computes over the content by default.
    type Digest: HashOneShot + HashAlgParams + AlgorithmOID;

    /// The algorithm's identifier.
    const ALGORITHM: OID<'static>;

    /// The context a certificate or CMS signature is made with: none.
    fn no_context<'c>() -> Self::Context<'c>;

    /// The `AlgorithmIdentifier` a signer writes: as provided, the OID with no parameters.
    fn algorithm_identifier() -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(Self::ALGORITHM)
    }

    /// What a CMS signer under this algorithm names as its digest algorithm:
    /// [`Digest`](Self::Digest)'s identifier with absent parameters, unless the algorithm's
    /// conventions give another.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if the digest's OID is not a valid object identifier.
    fn digest_algorithm_identifier() -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        crate::operator::digest_identifier::<Self::Digest>()
    }

    /// Whether `algorithm` names this algorithm to a verifier: as provided, only
    /// [`algorithm_identifier`](Self::algorithm_identifier) does.
    fn is_identified_by(algorithm: &AlgorithmIdentifier<'_>) -> bool {
        *algorithm == Self::algorithm_identifier()
    }
}
