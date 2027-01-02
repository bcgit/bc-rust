//! The error type of the `x509` and `operator` modules.

use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use bouncycastle_core::errors::{
    KDFError, KEMError, KeyAgreementError, KeyDecodingError, KeyTransportError, MACError, RNGError,
    SignatureError, SymmetricCipherError,
};

/// What can go wrong decoding, encoding, signing or verifying a certificate, or in an
/// [`operator`](crate::operator) signing or verifying for another structure.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PKIXError {
    /// The ASN.1 layer refused the encoding, a value broke one of the profile's constraints
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated)),
    /// or an output buffer was too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)).
    ASN1(Asn1Error),
    /// A value the profile does not allow in a certificate being created; the text says
    /// which.
    InvalidForCreation(&'static str),
    /// The certificate names a signature algorithm other than the one asked for, or its
    /// `signatureAlgorithm` and `tbsCertificate.signature` fields differ (RFC 5280 Section
    /// 4.1.1.2).
    AlgorithmMismatch,
    /// A key whose algorithm, curve or size is not one a run-time key reader supports.
    UnsupportedKeyAlgorithm,
    /// A key or a signature algorithm that a verifier's policy does not accept.
    NotAcceptedByPolicy,
    /// The recipient of an ECDH proof of possession (`operator::ecdh_pop`) cannot make or check it;
    /// the text says why.
    PopRecipient(&'static str),
    /// A name that cannot be looked for in a server's certificate; the text says what one
    /// is.
    InvalidServerName(&'static str),
    /// No entry of the certificate's subjectAltName is the server's name (RFC 9525).
    ServerNameMismatch,
    /// The signature BIT STRING has unused bits; a signature is whole octets.
    UnusedBitsInSignature,
    /// The certificate was built here rather than decoded, so it carries no signed bytes to
    /// verify; encode it and decode the result.
    NoSignedBytes,
    /// The signature did not verify, or could not be made.
    Signature(SignatureError),
    /// A KEM refused: a key that is not filled, an RNG that failed.
    KEM(KEMError),
    /// A key derivation refused its input.
    KDF(KDFError),
    /// A key agreement refused: a key that could not be generated, or a peer's key that
    /// gives no shared secret.
    KeyAgreement(KeyAgreementError),
    /// A public-key key transport refused: a key too long for it, a ciphertext that does
    /// not decrypt (one error, whatever the cause), an RNG that failed.
    KeyTransport(KeyTransportError),
    /// A content cipher or key wrap refused its input: a key of the wrong length, a wrapped
    /// key that does not unwrap, padding that is not there.
    Cipher(SymmetricCipherError),
    /// A MAC did not verify, or its key was refused.
    MAC(MACError),
    /// The RNG a value that is not a key was drawn from failed.
    RNG(RNGError),
}

impl core::fmt::Display for PKIXError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PKIXError::ASN1(e) => write!(f, "ASN.1: {e}"),
            PKIXError::InvalidForCreation(what) => write!(f, "cannot be created: {what}"),
            PKIXError::InvalidServerName(what) => write!(f, "not a server name: {what}"),
            PKIXError::ServerNameMismatch => {
                f.write_str("the certificate does not name the server")
            }
            PKIXError::AlgorithmMismatch => f.write_str("the signature algorithm is another"),
            PKIXError::UnsupportedKeyAlgorithm => f.write_str("unsupported key algorithm"),
            PKIXError::NotAcceptedByPolicy => f.write_str("not accepted by the verifier's policy"),
            PKIXError::PopRecipient(why) => write!(f, "the recipient of the proof: {why}"),
            PKIXError::UnusedBitsInSignature => f.write_str("the signature has unused bits"),
            PKIXError::NoSignedBytes => f.write_str("built, not decoded: no signed bytes"),
            PKIXError::Signature(e) => write!(f, "signature: {e}"),
            PKIXError::KEM(e) => write!(f, "KEM: {e}"),
            PKIXError::KDF(e) => write!(f, "key derivation: {e}"),
            PKIXError::KeyAgreement(e) => write!(f, "key agreement: {e}"),
            PKIXError::KeyTransport(e) => write!(f, "key transport: {e}"),
            PKIXError::Cipher(e) => write!(f, "cipher: {e}"),
            PKIXError::MAC(e) => write!(f, "MAC: {e}"),
            PKIXError::RNG(e) => write!(f, "RNG: {e}"),
        }
    }
}

impl core::error::Error for PKIXError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            PKIXError::ASN1(e) => Some(e),
            PKIXError::Signature(e) => Some(e),
            PKIXError::KEM(e) => Some(e),
            PKIXError::KDF(e) => Some(e),
            PKIXError::KeyAgreement(e) => Some(e),
            PKIXError::KeyTransport(e) => Some(e),
            PKIXError::Cipher(e) => Some(e),
            PKIXError::MAC(e) => Some(e),
            PKIXError::RNG(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for PKIXError {
    fn from(e: Asn1Error) -> Self {
        PKIXError::ASN1(e)
    }
}

/// A value that could not be built (an INTEGER that is not minimal, a BIT STRING with too
/// many unused bits), reported at offset 0.
impl From<ValueError> for PKIXError {
    fn from(e: ValueError) -> Self {
        PKIXError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

impl From<SignatureError> for PKIXError {
    fn from(e: SignatureError) -> Self {
        PKIXError::Signature(e)
    }
}

impl From<KeyDecodingError> for PKIXError {
    fn from(e: KeyDecodingError) -> Self {
        PKIXError::Signature(e.into())
    }
}

impl From<SymmetricCipherError> for PKIXError {
    fn from(e: SymmetricCipherError) -> Self {
        PKIXError::Cipher(e)
    }
}

impl From<KeyTransportError> for PKIXError {
    fn from(e: KeyTransportError) -> Self {
        PKIXError::KeyTransport(e)
    }
}

impl From<KEMError> for PKIXError {
    fn from(e: KEMError) -> Self {
        PKIXError::KEM(e)
    }
}

impl From<KeyAgreementError> for PKIXError {
    fn from(e: KeyAgreementError) -> Self {
        PKIXError::KeyAgreement(e)
    }
}

impl From<KDFError> for PKIXError {
    fn from(e: KDFError) -> Self {
        PKIXError::KDF(e)
    }
}

impl From<MACError> for PKIXError {
    fn from(e: MACError) -> Self {
        PKIXError::MAC(e)
    }
}

impl From<RNGError> for PKIXError {
    fn from(e: RNGError) -> Self {
        PKIXError::RNG(e)
    }
}
