//! The error type of the `x509` and `operator` modules.

use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use bouncycastle_core::errors::{
    KDFError, KEMError, KeyAgreementError, KeyDecodingError, KeyTransportError, MACError,
    SignatureError, SymmetricCipherError,
};

/// What can go wrong decoding, encoding, signing or verifying a certificate, or in an
/// [`operator`](crate::operator) signing or verifying for another structure.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PkixError {
    /// The ASN.1 layer refused the encoding, a value broke one of the profile's constraints
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated)),
    /// or an output buffer was too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)).
    Asn1(Asn1Error),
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
    Kem(KEMError),
    /// A key derivation refused its input.
    Kdf(KDFError),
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
    Mac(MACError),
}

impl core::fmt::Display for PkixError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PkixError::Asn1(e) => write!(f, "ASN.1: {e}"),
            PkixError::InvalidForCreation(what) => write!(f, "cannot be created: {what}"),
            PkixError::InvalidServerName(what) => write!(f, "not a server name: {what}"),
            PkixError::ServerNameMismatch => {
                f.write_str("the certificate does not name the server")
            }
            PkixError::AlgorithmMismatch => f.write_str("the signature algorithm is another"),
            PkixError::UnsupportedKeyAlgorithm => f.write_str("unsupported key algorithm"),
            PkixError::NotAcceptedByPolicy => f.write_str("not accepted by the verifier's policy"),
            PkixError::UnusedBitsInSignature => f.write_str("the signature has unused bits"),
            PkixError::NoSignedBytes => f.write_str("built, not decoded: no signed bytes"),
            PkixError::Signature(e) => write!(f, "signature: {e}"),
            PkixError::Kem(e) => write!(f, "KEM: {e}"),
            PkixError::Kdf(e) => write!(f, "key derivation: {e}"),
            PkixError::KeyAgreement(e) => write!(f, "key agreement: {e}"),
            PkixError::KeyTransport(e) => write!(f, "key transport: {e}"),
            PkixError::Cipher(e) => write!(f, "cipher: {e}"),
            PkixError::Mac(e) => write!(f, "MAC: {e}"),
        }
    }
}

impl core::error::Error for PkixError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            PkixError::Asn1(e) => Some(e),
            PkixError::Signature(e) => Some(e),
            PkixError::Kem(e) => Some(e),
            PkixError::Kdf(e) => Some(e),
            PkixError::KeyAgreement(e) => Some(e),
            PkixError::KeyTransport(e) => Some(e),
            PkixError::Cipher(e) => Some(e),
            PkixError::Mac(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for PkixError {
    fn from(e: Asn1Error) -> Self {
        PkixError::Asn1(e)
    }
}

/// A value that could not be built (an INTEGER that is not minimal, a BIT STRING with too
/// many unused bits), reported at offset 0.
impl From<ValueError> for PkixError {
    fn from(e: ValueError) -> Self {
        PkixError::Asn1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

impl From<SignatureError> for PkixError {
    fn from(e: SignatureError) -> Self {
        PkixError::Signature(e)
    }
}

impl From<KeyDecodingError> for PkixError {
    fn from(e: KeyDecodingError) -> Self {
        PkixError::Signature(e.into())
    }
}

impl From<SymmetricCipherError> for PkixError {
    fn from(e: SymmetricCipherError) -> Self {
        PkixError::Cipher(e)
    }
}

impl From<KeyTransportError> for PkixError {
    fn from(e: KeyTransportError) -> Self {
        PkixError::KeyTransport(e)
    }
}

impl From<KEMError> for PkixError {
    fn from(e: KEMError) -> Self {
        PkixError::Kem(e)
    }
}

impl From<KeyAgreementError> for PkixError {
    fn from(e: KeyAgreementError) -> Self {
        PkixError::KeyAgreement(e)
    }
}

impl From<KDFError> for PkixError {
    fn from(e: KDFError) -> Self {
        PkixError::Kdf(e)
    }
}

impl From<MACError> for PkixError {
    fn from(e: MACError) -> Self {
        PkixError::Mac(e)
    }
}
