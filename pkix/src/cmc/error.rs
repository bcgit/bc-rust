//! The module's error type.

use crate::PKIXError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use crate::cmc::BodyPartID;
use crate::cms::CMSError;
use bouncycastle_core::errors::RNGError;

/// What can go wrong decoding or creating a PKI Request or Response.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CMCError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints,
    /// or an output buffer was too small.
    ASN1(Asn1Error),
    /// The value of the control numbered so does not decode as its type. In a certification
    /// request, here and below, the number is the request's.
    InvalidControlValue(BodyPartID, Asn1Error),
    /// The control numbered so has no value or several, where its syntax has one.
    ControlValueCount(BodyPartID),
    /// The control numbered so is one that was asked for as the only one of its type, and is
    /// not the first.
    RepeatedControl(BodyPartID),
    /// The control numbered so is one that RFC 10002 does not allow where it is.
    MisplacedControl(BodyPartID),
    /// A value RFC 10002 does not allow in a message being created; the text says which.
    InvalidForCreation(&'static str),
    /// Two body parts of one message have this number: "The body part identifier MUST be
    /// unique within a single PKIData or PKIResponse" (RFC 10002 Section 3.2.2).
    RepeatedBodyPartID(BodyPartID),
    /// A body part is numbered 0, which "is reserved for use as the reference to the current
    /// PKIData object" (RFC 10002 Section 3.2.2).
    ReservedBodyPartID,
    /// The sequences of the message in which the parts' numbers do not ascend have more than
    /// 4096 parts together: checking that none is repeated would be more work than this
    /// library does for a message. A sequence whose numbers ascend may have any number of
    /// parts, whatever the numbers in the other sequences.
    TooManyBodyParts,
    /// The CMS layer refused the message, or its signature or MAC did not verify.
    CMS(CMSError),
    /// The content is not of the type asked for, `id-cct-PKIData` or `id-cct-PKIResponse`.
    ContentType,
    /// There are more signers than [`MAX_SIGNERS`](crate::cmc::MAX_SIGNERS).
    TooManySigners,
    /// There is no signer, or not one for each certificate given, or several where the requested
    /// key signs: "there MUST be only one SignerInfo in the SignedData" (RFC 10002 Section 3.2).
    /// Or there is one where there is to be none.
    SignerCount,
    /// The message has no certificate for one of its signers.
    NoSignerCertificate,
    /// The signers and the certificates given for them do not name each other one for one.
    SignerCertificateMismatch,
    /// The signer is not named by subject key identifier, as the requested key has to be (RFC
    /// 10002 Section 3.2).
    SignerNotByKeyIdentifier,
    /// The request whose key signs does not ask for the subject key identifier extension, which
    /// it has to (RFC 10002 Section 3.2): of a message read, no request in it does.
    NoSubjectKeyIdentifier,
    /// The extensions that the certification request numbered so asks for do not decode.
    InvalidRequestExtensions(BodyPartID, PKIXError),
    /// No request in the message asks for the subject key identifier that names the signer, or
    /// there is no request.
    NoRequestForSigner,
    /// Requests for different keys ask for the subject key identifier that names the signer.
    AmbiguousSigner,
    /// An authenticated-data has no recipient, or several: each of them has the MAC key, and could
    /// have made the message.
    RecipientCount,
    /// The recipient of an authenticated-data is not a password recipient, which it has to be
    /// (RFC 10002 Section 3.2).
    RecipientNotPassword,
    /// The MAC key did not unwrap under the shared secret, or the MAC did not verify: the secret is
    /// not the one the message was made with, or the message is not as it was made. Which of them
    /// is not known.
    SharedSecretRefused,
    /// The Identification control of a request names another shared secret than the one it
    /// verified under.
    IdentificationMismatch,
    /// A message without a signature that is no revocation request: it has no Revocation Request
    /// control, or it has a certification request or a message nested in it.
    NotRevocationRequest,
    /// A signed-data that is no Simple PKI Response: it has content, a content type other than
    /// `id-data` or a signer.
    NotCertsOnly,
    /// A Simple PKI Response without a certificate.
    NoCertificates,
    /// The CMC Unsigned Data attribute is there twice, has no value, or is not the same in all
    /// signers (RFC 10002 Section 3.2.3).
    UnsignedData,
    /// The RNG a nonce or a transaction identifier was drawn from failed.
    RNG(RNGError),
}

impl CMCError {
    /// The number of the control or request that the error is about, for the status a server
    /// answers with. `None` if it is about no one part, and then the status is for
    /// [`BodyPartID::CURRENT`], the whole message: so also for a
    /// [`RepeatedBodyPartID`](Self::RepeatedBodyPartID), a number that two parts have.
    pub fn body_part_id(&self) -> Option<BodyPartID> {
        match self {
            CMCError::InvalidControlValue(id, _)
            | CMCError::ControlValueCount(id)
            | CMCError::RepeatedControl(id)
            | CMCError::MisplacedControl(id)
            | CMCError::InvalidRequestExtensions(id, _) => Some(*id),
            _ => None,
        }
    }
}

impl core::fmt::Display for CMCError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CMCError::ASN1(e) => write!(f, "ASN.1: {e}"),
            CMCError::InvalidControlValue(id, e) => write!(f, "the value of control {id}: {e}"),
            CMCError::ControlValueCount(id) => write!(f, "control {id} does not have one value"),
            CMCError::RepeatedControl(id) => {
                write!(f, "control {id} repeats one that is to be there once")
            }
            CMCError::MisplacedControl(id) => write!(f, "control {id} may not be where it is"),
            CMCError::InvalidForCreation(what) => write!(f, "cannot be created: {what}"),
            CMCError::RepeatedBodyPartID(id) => write!(f, "two body parts are numbered {id}"),
            CMCError::ReservedBodyPartID => f.write_str("a body part is numbered 0"),
            CMCError::TooManyBodyParts => {
                f.write_str("too many body parts whose numbers are out of order")
            }
            CMCError::CMS(e) => write!(f, "CMS: {e}"),
            CMCError::ContentType => f.write_str("the content is not of the type asked for"),
            CMCError::TooManySigners => f.write_str("there are more signers than are verified"),
            CMCError::SignerCount => f.write_str("not the number of signers there has to be"),
            CMCError::NoSignerCertificate => {
                f.write_str("the message has no certificate for a signer")
            }
            CMCError::SignerCertificateMismatch => {
                f.write_str("the signers are not those of the certificates")
            }
            CMCError::SignerNotByKeyIdentifier => {
                f.write_str("the signer is not named by subject key identifier")
            }
            CMCError::NoSubjectKeyIdentifier => {
                f.write_str("the signer's request asks for no subject key identifier")
            }
            CMCError::InvalidRequestExtensions(id, e) => {
                write!(f, "the extensions request {id} asks for: {e}")
            }
            CMCError::NoRequestForSigner => f.write_str("no request is for the signer's key"),
            CMCError::AmbiguousSigner => {
                f.write_str("requests for different keys have the signer's key identifier")
            }
            CMCError::RecipientCount => f.write_str("there is not exactly one recipient"),
            CMCError::RecipientNotPassword => {
                f.write_str("the recipient is not a password recipient")
            }
            CMCError::SharedSecretRefused => {
                f.write_str("the shared secret is another, or the message was changed")
            }
            CMCError::IdentificationMismatch => {
                f.write_str("the request names another shared secret")
            }
            CMCError::NotRevocationRequest => {
                f.write_str("the message has no signature and is no revocation request")
            }
            CMCError::NotCertsOnly => f.write_str("the signed-data has content or a signer"),
            CMCError::NoCertificates => f.write_str("the response has no certificate"),
            CMCError::UnsignedData => {
                f.write_str("the CMC Unsigned Data attribute is not as it has to be")
            }
            CMCError::RNG(e) => write!(f, "RNG: {e}"),
        }
    }
}

impl core::error::Error for CMCError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CMCError::ASN1(e) | CMCError::InvalidControlValue(_, e) => Some(e),
            CMCError::CMS(e) => Some(e),
            CMCError::InvalidRequestExtensions(_, e) => Some(e),
            CMCError::RNG(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CMCError {
    fn from(e: Asn1Error) -> Self {
        CMCError::ASN1(e)
    }
}

impl From<CMSError> for CMCError {
    fn from(e: CMSError) -> Self {
        CMCError::CMS(e)
    }
}

impl From<PKIXError> for CMCError {
    fn from(e: PKIXError) -> Self {
        CMCError::CMS(e.into())
    }
}

impl From<RNGError> for CMCError {
    fn from(e: RNGError) -> Self {
        CMCError::RNG(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CMCError {
    fn from(e: ValueError) -> Self {
        CMCError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}
