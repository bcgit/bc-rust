//! The crate's error type.

use crate::PKIXError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use bouncycastle_core::errors::{KeyDecodingError, SignatureError};

/// What can go wrong decoding a CMS message or verifying a signer.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CMSError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated)),
    /// or an output buffer was too small.
    ASN1(Asn1Error),
    /// A certificate inside the message, or the signature value's conversion, was refused by
    /// the certificate crate.
    PKIX(PKIXError),
    /// The `ContentInfo` is not signed-data (RFC 5652 Section 5.1).
    NotSignedData,
    /// The `ContentInfo` is not enveloped-data (RFC 5652 Section 6.1).
    NotEnvelopedData,
    /// The content type is not `id-encryptedData`.
    NotEncryptedData,
    /// The `ContentInfo` is not authenticated-enveloped-data (RFC 5083 Section 2.1).
    NotAuthEnvelopedData,
    /// The `ContentInfo` is not authenticated-data (RFC 5652 Section 9.1).
    NotAuthenticatedData,
    /// An authenticated-enveloped-data whose content is not `id-data` has no authenticated
    /// attributes: "The authAttrs MUST be present if the content type carried in
    /// EncryptedContentInfo is not id-data." The same of authenticated-data (RFC 5652
    /// Section 9.1).
    NoAuthenticatedAttributes,
    /// The recipient is an alternative of `RecipientInfo` that is not typed here, or its
    /// encrypted key is longer than any key transport's.
    UnsupportedRecipient,
    /// The message has no entry for the recipient asked for.
    NoRecipient,
    /// There are several certificates for the key that one was looked for.
    SeveralCertificates,
    /// A stream reader or writer kept no digest of the content under the signer's digest
    /// algorithm: it is none of the hashes kept, or one more than are kept at once.
    NoContentDigest,
    /// The signer has no signed attributes: its signature is over the content itself and
    /// cannot be verified from the content's digest, or the content is not `id-data`, which
    /// a signature must have them for (RFC 5652 Section 5.3).
    NoSignedAttributes,
    /// The signed-data or authenticated-data does not carry its content: the signature or
    /// MAC is external (RFC 5652 Section 5.2), and the content comes from the caller.
    NoEncapsulatedContent,
    /// The signed-data or authenticated-data carries its content, and was given other
    /// content to verify as an external one's.
    ContentNotDetached,
    /// The enveloped-data does not carry its encrypted content.
    NoEncryptedContent,
    /// An attribute that must have exactly one value has none or several (RFC 5652 Sections
    /// 11.1 and 11.2).
    AttributeValueCount,
    /// A signed attribute the signer must carry is absent (RFC 5652 Section 5.3); the text
    /// names it.
    MissingAttribute(&'static str),
    /// A signed attribute that may be there once is there again (RFC 5652 Sections 11.1 to
    /// 11.3); the text names it.
    RepeatedAttribute(&'static str),
    /// A builder was given an attribute it does not take from the caller: one it writes
    /// itself, a second of one type, or one the type's specification keeps out of the set
    /// it was given for.
    RefusedAttribute,
    /// The content-type attribute does not match the encapsulated content type (RFC 5652
    /// Sections 5.6 and 9.3).
    ContentTypeMismatch,
    /// The signer's digest algorithm is not the one verification was asked to use, or carries
    /// parameters other than absent or NULL; or an authenticated-data's is not one served.
    DigestAlgorithmMismatch,
    /// The message-digest attribute is not the digest of the content (RFC 5652 Sections 5.6
    /// and 9.3).
    MessageDigestMismatch,
    /// The signer's signature algorithm is not the one verification was asked to use.
    SignatureAlgorithmMismatch,
    /// The signer's CMS algorithm protection attribute does not name its digest and
    /// signature algorithms, or is not one attribute naming a signature algorithm (RFC
    /// 6211 Sections 2 and 3.1); or an authenticated-data's does not name its digest and
    /// MAC algorithms (Section 3.2).
    AlgorithmProtectionMismatch,
    /// The signature did not verify.
    Signature(SignatureError),
}

impl core::fmt::Display for CMSError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            CMSError::ASN1(e) => return write!(f, "ASN.1: {e}"),
            CMSError::PKIX(e) => return write!(f, "{e}"),
            CMSError::MissingAttribute(name) => return write!(f, "no {name} attribute"),
            CMSError::RepeatedAttribute(name) => {
                return write!(f, "more than one {name} attribute");
            }
            CMSError::Signature(e) => return write!(f, "signature: {e}"),
            CMSError::NotSignedData => "not signed-data",
            CMSError::NotEnvelopedData => "not enveloped-data",
            CMSError::NotEncryptedData => "not encrypted-data",
            CMSError::NotAuthEnvelopedData => "not authenticated-enveloped-data",
            CMSError::NotAuthenticatedData => "not authenticated-data",
            CMSError::NoAuthenticatedAttributes => "no authenticated attributes",
            CMSError::UnsupportedRecipient => "unsupported recipient",
            CMSError::NoRecipient => "no entry for the recipient",
            CMSError::SeveralCertificates => "several certificates for the key",
            CMSError::NoContentDigest => "no digest of the content under the signer's algorithm",
            CMSError::NoSignedAttributes => "no signed attributes",
            CMSError::NoEncapsulatedContent => "the content is not in the message",
            CMSError::ContentNotDetached => "the content is in the message",
            CMSError::NoEncryptedContent => "the encrypted content is not in the message",
            CMSError::AttributeValueCount => "an attribute without exactly one value",
            CMSError::RefusedAttribute => "an attribute the builder does not take",
            CMSError::ContentTypeMismatch => "the content-type attribute is another type",
            CMSError::DigestAlgorithmMismatch => "the digest algorithm is another",
            CMSError::MessageDigestMismatch => "the message digest is not the content's",
            CMSError::SignatureAlgorithmMismatch => "the signature algorithm is another",
            CMSError::AlgorithmProtectionMismatch => {
                "the algorithm protection attribute names other algorithms"
            }
        })
    }
}

impl core::error::Error for CMSError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CMSError::ASN1(e) => Some(e),
            CMSError::PKIX(e) => Some(e),
            CMSError::Signature(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CMSError {
    fn from(e: Asn1Error) -> Self {
        CMSError::ASN1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CMSError {
    fn from(e: ValueError) -> Self {
        CMSError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

impl From<PKIXError> for CMSError {
    fn from(e: PKIXError) -> Self {
        match e {
            PKIXError::Signature(e) => CMSError::Signature(e),
            PKIXError::ASN1(e) => CMSError::ASN1(e),
            other => CMSError::PKIX(other),
        }
    }
}

impl From<SignatureError> for CMSError {
    fn from(e: SignatureError) -> Self {
        CMSError::Signature(e)
    }
}

impl From<KeyDecodingError> for CMSError {
    fn from(e: KeyDecodingError) -> Self {
        CMSError::Signature(e.into())
    }
}
