//! The crate's error type.

use crate::PkixError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};

/// What can go wrong decoding a CMS message or verifying a signer.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CmsError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated)),
    /// or an output buffer was too small.
    Asn1(Asn1Error),
    /// A certificate inside the message, or the signature value's conversion, was refused by
    /// the certificate crate.
    X509(PkixError),
    /// The `ContentInfo` is not signed-data (RFC 5652 Section 5.1).
    NotSignedData,
    /// The `ContentInfo` is not enveloped-data (RFC 5652 Section 6.1).
    NotEnvelopedData,
    /// The content type is not `id-encryptedData`.
    NotEncryptedData,
    /// The `ContentInfo` is not authenticated-enveloped-data (RFC 5083 Section 2.1).
    NotAuthEnvelopedData,
    /// An authenticated-enveloped-data whose content is not `id-data` has no authenticated
    /// attributes: "The authAttrs MUST be present if the content type carried in
    /// EncryptedContentInfo is not id-data."
    NoAuthenticatedAttributes,
    /// The recipient is an alternative of `RecipientInfo` that is not typed here, or its
    /// encrypted key is longer than any key transport's.
    UnsupportedRecipient,
    /// The message has no entry for the recipient asked for.
    NoRecipient,
    /// A stream reader or writer kept no digest of the content under the signer's digest
    /// algorithm: it is none of the hashes kept, or one more than are kept at once.
    NoContentDigest,
    /// The signer has no signed attributes, so its signature is over the content itself
    /// and cannot be verified from the content's digest.
    NoSignedAttributes,
    /// The signed-data does not carry its content: the signature is external (RFC 5652
    /// Section 5.2), and the content comes from the caller.
    NoEncapsulatedContent,
    /// The signed-data carries its content, and was given other content to verify as an
    /// external signature's.
    ContentNotDetached,
    /// The enveloped-data does not carry its encrypted content.
    NoEncryptedContent,
    /// An attribute that must have exactly one value has none or several (RFC 5652 Sections
    /// 11.1 and 11.2).
    AttributeValueCount,
    /// A signed attribute the signer must carry is absent (RFC 5652 Section 5.3); the text
    /// names it.
    MissingAttribute(&'static str),
    /// The content-type attribute does not match the encapsulated content type (RFC 5652
    /// Section 5.6).
    ContentTypeMismatch,
    /// The signer's digest algorithm is not the one verification was asked to use, or carries
    /// parameters other than absent or NULL.
    DigestAlgorithmMismatch,
    /// The message-digest attribute is not the digest of the content (RFC 5652 Section 5.6).
    MessageDigestMismatch,
    /// The signer's signature algorithm is not the one verification was asked to use.
    SignatureAlgorithmMismatch,
    /// The signature did not verify.
    Signature(SignatureError),
}

impl core::fmt::Display for CmsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            CmsError::Asn1(e) => return write!(f, "ASN.1: {e}"),
            CmsError::X509(e) => return write!(f, "{e}"),
            CmsError::MissingAttribute(name) => return write!(f, "no {name} attribute"),
            CmsError::Signature(e) => return write!(f, "signature: {e}"),
            CmsError::NotSignedData => "not signed-data",
            CmsError::NotEnvelopedData => "not enveloped-data",
            CmsError::NotEncryptedData => "not encrypted-data",
            CmsError::NotAuthEnvelopedData => "not authenticated-enveloped-data",
            CmsError::NoAuthenticatedAttributes => "no authenticated attributes",
            CmsError::UnsupportedRecipient => "unsupported recipient",
            CmsError::NoRecipient => "no entry for the recipient",
            CmsError::NoContentDigest => "no digest of the content under the signer's algorithm",
            CmsError::NoSignedAttributes => "no signed attributes",
            CmsError::NoEncapsulatedContent => "the content is not in the message",
            CmsError::ContentNotDetached => "the content is in the message",
            CmsError::NoEncryptedContent => "the encrypted content is not in the message",
            CmsError::AttributeValueCount => "an attribute without exactly one value",
            CmsError::ContentTypeMismatch => "the content-type attribute is another type",
            CmsError::DigestAlgorithmMismatch => "the digest algorithm is another",
            CmsError::MessageDigestMismatch => "the message digest is not the content's",
            CmsError::SignatureAlgorithmMismatch => "the signature algorithm is another",
        })
    }
}

impl core::error::Error for CmsError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CmsError::Asn1(e) => Some(e),
            CmsError::X509(e) => Some(e),
            CmsError::Signature(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CmsError {
    fn from(e: Asn1Error) -> Self {
        CmsError::Asn1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CmsError {
    fn from(e: ValueError) -> Self {
        CmsError::Asn1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

impl From<PkixError> for CmsError {
    fn from(e: PkixError) -> Self {
        match e {
            PkixError::Signature(e) => CmsError::Signature(e),
            PkixError::Asn1(e) => CmsError::Asn1(e),
            other => CmsError::X509(other),
        }
    }
}

impl From<SignatureError> for CmsError {
    fn from(e: SignatureError) -> Self {
        CmsError::Signature(e)
    }
}

impl From<KeyDecodingError> for CmsError {
    fn from(e: KeyDecodingError) -> Self {
        CmsError::Signature(e.into())
    }
}
