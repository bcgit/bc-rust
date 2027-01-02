//! The module's error type.

use crate::PKIXError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use crate::cmc::{BodyPartID, CMCFailInfo};
use crate::cms::CMSError;
use bouncycastle_core::errors::{
    KeyTransportError, RNGError, SignatureError, SymmetricCipherError,
};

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
    /// parts, whatever the numbers in the other sequences. The same of answers to challenges
    /// (`PopAnswers`, feature `mac`) that are not in the order of their requests.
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
    /// The MAC key did not unwrap under the shared secret, or the MAC or the content's digest did
    /// not verify: the secret is not the one the message was made with, or the message is not as it
    /// was made. Which of them is not known.
    SharedSecretRefused,
    /// The Identification control of a request names another shared secret than the one it
    /// verified under.
    IdentificationMismatch,
    /// A message has no identity proof.
    NoIdentityProof,
    /// A message has no certification request, and there is nothing that an identity proof is over
    /// or a POP link is in.
    NoCertificationRequest,
    /// The identity proof was made with another secret than the one it was verified with, or for
    /// other certification requests than the message has, or its `reqSequence` was encoded again.
    /// Which of them is not known.
    IdentityProofRefused,
    /// The identity proof in the control numbered so is made by an algorithm that is not accepted:
    /// one that is not known, one the verifier was told to leave out, or SHA-1.
    IdentityProofAlgorithm(BodyPartID),
    /// The POP link witness in the certification request numbered so is made by an algorithm that
    /// is not accepted, as [`IdentityProofAlgorithm`](Self::IdentityProofAlgorithm), or by PBKDF2
    /// for a key of fewer than 20 octets.
    PopLinkAlgorithm(BodyPartID),
    /// A message has no POP Link Random control, or one without octets, which the witnesses in its
    /// certification requests are MACs of.
    NoPopLinkRandom,
    /// The certification request numbered so has no POP link witness: "servers MUST verify that
    /// each certification request contains a copy" (RFC 10002 Section 6.3.1.1).
    MissingPopLinkWitness(BodyPartID),
    /// The CRMF request numbered so has a POP link witness that its own proof of possession is not
    /// over: one with a `poposkInput`, with `raVerified`, or that gives away the key.
    PopLinkWitnessNotCovered(BodyPartID),
    /// The POP link witness in the certification request numbered so was made with another secret,
    /// or for another random string. **A peer that puts the identifier in the key after the secret,
    /// as Dogtag PKI does and RFC 10002 does not, gives this too, with the right secret**: for it
    /// there is `ProofVerifier::with_identifier_in_pop_link_key`.
    PopLinkWitnessRefused(BodyPartID),
    /// The message has no certification request of this number, or not as it was when its key was
    /// challenged: what was proved for that one says nothing of this.
    ChallengedRequestChanged(BodyPartID),
    /// A message has no `DecryptedPOP` for the certification request numbered so.
    NoDecryptedPOP(BodyPartID),
    /// The `DecryptedPOP` for the certification request numbered so was not made with the value that
    /// was encrypted to its key, or by another algorithm than the challenge named. Which of them is
    /// not known.
    DecryptedPOPRefused(BodyPartID),
    /// The challenge is about a certification request, numbered so, that the client did not send:
    /// another asks for a certificate for a key, and passes the challenge on to who has it.
    ChallengeNotForOwnRequest(BodyPartID),
    /// The challenge about the certification request numbered so names a hash or a MAC that is not
    /// one of `ProofHash`'s.
    ChallengeAlgorithm(BodyPartID),
    /// The value in the challenge about the certification request numbered so did not decrypt, or
    /// its witness is another's. Which of them is not said, here or to the server.
    ChallengeRefused(BodyPartID),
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
    /// A response returns another transaction identifier or nonce than the request had, or one
    /// where it had none: it answers another request.
    ReturnedControlMismatch,
    /// A response does not return the transaction identifier or the nonce of the request, which it
    /// has to (RFC 10002 Section 6.6).
    MissingReturnedControl,
    /// A transaction identifier or nonce has more octets than
    /// [`MAX_STORED_LEN`](crate::cmc::MAX_STORED_LEN).
    TooLongToStore,
    /// A message under a shared secret, or the POP link witnesses of one, ask for more iterations
    /// of PBKDF2 than the limit the reader has set. Nothing was derived, and the secret may be the
    /// right one.
    TooManyIterations,
    /// The RNG failed that a nonce, a transaction identifier, or a salt or key of a message under a
    /// shared secret was drawn from.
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
            | CMCError::IdentityProofAlgorithm(id)
            | CMCError::PopLinkAlgorithm(id)
            | CMCError::MissingPopLinkWitness(id)
            | CMCError::PopLinkWitnessNotCovered(id)
            | CMCError::PopLinkWitnessRefused(id)
            | CMCError::ChallengedRequestChanged(id)
            | CMCError::NoDecryptedPOP(id)
            | CMCError::DecryptedPOPRefused(id)
            | CMCError::ChallengeNotForOwnRequest(id)
            | CMCError::ChallengeAlgorithm(id)
            | CMCError::ChallengeRefused(id)
            | CMCError::InvalidRequestExtensions(id, _) => Some(*id),
            _ => None,
        }
    }

    /// The reason for a server to give for this error, in a refusal of the part
    /// [`body_part_id`](Self::body_part_id) names or else of the whole message. It is RFC 10002's
    /// where that fixes one, and otherwise this library's choice:
    ///
    /// * [`BAD_MESSAGE_CHECK`](CMCFailInfo::BAD_MESSAGE_CHECK) for a signature that does not verify
    ///   and for encrypted content that does not decrypt (Sections 3.2.1.3.3 to 3.2.1.3.5). Signed
    ///   attributes that are missing, repeated or without one value, or that name another content
    ///   type or other algorithms, are a signature that does not verify (RFC 5652 Sections 5.3,
    ///   5.6, 11.1 and 11.2, RFC 6211 Section 3), and the same of an authenticated-data gives the
    ///   same;
    /// * [`BAD_REQUEST`](CMCFailInfo::BAD_REQUEST) for a control of the request that is not valid
    ///   (Section 3.2.1.1), and for extensions that do not decode, numbers that are repeated or 0,
    ///   no certification request, and too many parts or signers;
    /// * [`BAD_IDENTITY`](CMCFailInfo::BAD_IDENTITY) for an identity proof that does not
    ///   verify, for whatever reason, which "MUST have a value of badIdentity" (Section 6.2.1), is
    ///   missing or names another secret;
    /// * [`BAD_ALG`](CMCFailInfo::BAD_ALG) for a POP link witness by an algorithm that is not
    ///   accepted and [`POP_FAILED`](CMCFailInfo::POP_FAILED) for one that is missing or refused,
    ///   by what Section 6.1.4 has these two mean;
    /// * [`POP_FAILED`](CMCFailInfo::POP_FAILED) for an answer to a challenge that is refused, and
    ///   [`POP_REQUIRED`](CMCFailInfo::POP_REQUIRED) for none. It is also what a **client** gives
    ///   the server for every challenge that it does not answer (Section 6.7).
    ///
    /// **`None` is not that there is no error**: the server decides what the answer to it is. So
    /// for a shared secret that is refused, a request that does not decode and
    /// [`SignerCount`](Self::SignerCount), which may be that the server gave too few certificates,
    /// and for a failure of the server's own, which the client is not to have the detail of.
    ///
    /// A message whose signature does not verify may be one not to answer
    /// ([`PKIData::is_status_only`](crate::cmc::PKIData::is_status_only)).
    pub fn fail_info(&self) -> Option<CMCFailInfo> {
        match self {
            CMCError::InvalidControlValue(..)
            | CMCError::ControlValueCount(_)
            | CMCError::RepeatedControl(_)
            | CMCError::MisplacedControl(_)
            | CMCError::InvalidRequestExtensions(..)
            | CMCError::RepeatedBodyPartID(_)
            | CMCError::ReservedBodyPartID
            | CMCError::TooManyBodyParts
            | CMCError::TooManySigners
            | CMCError::NoCertificationRequest => Some(CMCFailInfo::BAD_REQUEST),
            CMCError::NoIdentityProof
            | CMCError::IdentityProofRefused
            | CMCError::IdentityProofAlgorithm(_)
            | CMCError::IdentificationMismatch => Some(CMCFailInfo::BAD_IDENTITY),
            CMCError::PopLinkAlgorithm(_) => Some(CMCFailInfo::BAD_ALG),
            CMCError::NoPopLinkRandom
            | CMCError::MissingPopLinkWitness(_)
            | CMCError::PopLinkWitnessNotCovered(_)
            | CMCError::PopLinkWitnessRefused(_)
            | CMCError::ChallengedRequestChanged(_)
            | CMCError::DecryptedPOPRefused(_)
            | CMCError::ChallengeNotForOwnRequest(_)
            | CMCError::ChallengeAlgorithm(_)
            | CMCError::ChallengeRefused(_) => Some(CMCFailInfo::POP_FAILED),
            CMCError::NoDecryptedPOP(_) => Some(CMCFailInfo::POP_REQUIRED),
            // A signature of the wrong length or form is one that does not verify.
            CMCError::CMS(
                CMSError::MessageDigestMismatch
                | CMSError::ContentTypeMismatch
                | CMSError::AlgorithmProtectionMismatch
                | CMSError::NoSignedAttributes
                | CMSError::MissingAttribute(_)
                | CMSError::RepeatedAttribute(_)
                | CMSError::AttributeValueCount
                | CMSError::Signature(
                    SignatureError::SignatureVerificationFailed
                    | SignatureError::DecodingError(_)
                    | SignatureError::LengthError(_),
                )
                | CMSError::PKIX(
                    PKIXError::Cipher(
                        SymmetricCipherError::AEADTagCheckFailed
                        | SymmetricCipherError::DecryptionFailed,
                    )
                    | PKIXError::KeyTransport(KeyTransportError::DecryptionFailed),
                ),
            ) => Some(CMCFailInfo::BAD_MESSAGE_CHECK),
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
            CMCError::NoIdentityProof => f.write_str("the message has no identity proof"),
            CMCError::NoCertificationRequest => {
                f.write_str("the message has no certification request")
            }
            CMCError::IdentityProofRefused => f.write_str(
                "the identity proof is of another shared secret, or the requests were changed",
            ),
            CMCError::IdentityProofAlgorithm(id) => {
                write!(f, "the algorithm of the identity proof in control {id} is not accepted")
            }
            CMCError::PopLinkAlgorithm(id) => {
                write!(f, "the algorithm of the POP link witness of request {id} is not accepted")
            }
            CMCError::NoPopLinkRandom => f.write_str("the message has no POP link random"),
            CMCError::MissingPopLinkWitness(id) => {
                write!(f, "request {id} has no POP link witness")
            }
            CMCError::PopLinkWitnessNotCovered(id) => {
                write!(
                    f,
                    "the proof of possession of request {id} is not over its POP link witness"
                )
            }
            CMCError::PopLinkWitnessRefused(id) => write!(
                f,
                "the POP link witness of request {id} is of another shared secret or random, or \
                 its key was made otherwise"
            ),
            CMCError::ChallengedRequestChanged(id) => {
                write!(f, "request {id} is not there as it was when its key was challenged")
            }
            CMCError::NoDecryptedPOP(id) => {
                write!(f, "the message has no answer to the challenge about request {id}")
            }
            CMCError::DecryptedPOPRefused(id) => {
                write!(f, "the proof of possession for request {id} does not verify")
            }
            CMCError::ChallengeNotForOwnRequest(id) => {
                write!(f, "the challenge about request {id} is not for a request that was sent")
            }
            CMCError::ChallengeAlgorithm(id) => {
                write!(f, "an algorithm of the challenge about request {id} is not supported")
            }
            CMCError::ChallengeRefused(id) => {
                write!(f, "the challenge about request {id} did not decrypt to what it is to")
            }
            CMCError::NotRevocationRequest => {
                f.write_str("the message has no signature and is no revocation request")
            }
            CMCError::NotCertsOnly => f.write_str("the signed-data has content or a signer"),
            CMCError::NoCertificates => f.write_str("the response has no certificate"),
            CMCError::UnsignedData => {
                f.write_str("the CMC Unsigned Data attribute is not as it has to be")
            }
            CMCError::ReturnedControlMismatch => {
                f.write_str("the response answers another request")
            }
            CMCError::MissingReturnedControl => {
                f.write_str("the response does not say which request it answers")
            }
            CMCError::TooLongToStore => {
                f.write_str("the transaction identifier or nonce is too long to store")
            }
            CMCError::TooManyIterations => {
                f.write_str("the message asks for more iterations than are allowed")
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
