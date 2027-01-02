//! The module's error type.

use crate::PKIXError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};

/// What can go wrong decoding, creating or checking a PKI message.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CMPError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints,
    /// or an output buffer was too small.
    ASN1(Asn1Error),
    /// A signer, verifier or MAC operator refused.
    PKIX(PKIXError),
    /// A value RFC 9810 does not allow in a message being created; the text says which.
    InvalidForCreation(&'static str),
    /// The message has no protection, or no `protectionAlg` to check it under.
    NotProtected,
    /// A message breaks a rule of the profile it was checked under (RFC 9483 Section 3.5);
    /// `fail_info` is the [`PKIFailureInfo`](crate::cmp::PKIFailureInfo) bit the profile
    /// names for the rule, for the error message that answers it, and the text says which.
    Validation {
        /// The failure bit.
        fail_info: u32,
        /// The rule.
        what: &'static str,
    },
    /// The other side answered with an error message or a rejection, whose reasons
    /// [`lightweight::rejection`](crate::cmp::lightweight::rejection) reads from the message.
    Rejected,
    /// The response is delayed (RFC 9483 Section 4.4): the status is `waiting`.
    Waiting,
    /// The KEM ciphertext the other side sent did not decapsulate to a key. "The PKI management
    /// operation SHALL be terminated" (RFC 9810 Section 5.1.3.4).
    Decapsulation(PKIXError),
    /// The certificate of a signed message's sender has no valid certification path.
    #[cfg(any(
        feature = "ecdsa",
        feature = "lms",
        feature = "mldsa",
        feature = "rsa",
        feature = "slhdsa"
    ))]
    SignerPath(crate::certpath::CertPathError),
    /// The stored octets are not those of the operation asked for, or not of an operation
    /// ([`Transaction::from_stored`](crate::cmp::lightweight::Transaction::from_stored)).
    StoredTransaction,
    /// What was to be encrypted for a message could not be.
    CMS(crate::cms::CMSError),
    /// The random number generator failed.
    RNG(bouncycastle_core::errors::RNGError),
    /// The signature did not verify, or could not be made.
    Signature(bouncycastle_core::errors::SignatureError),
    /// The MAC did not verify, or could not be made.
    MAC(bouncycastle_core::errors::MACError),
}

impl CMPError {
    /// The [`PKIFailureInfo`](crate::cmp::PKIFailureInfo) bit to give the other side for this
    /// error, a failure to accept its message. Where RFC 9483 Section 3.5 has one for the rule it
    /// is that, and otherwise this library's choice:
    ///
    /// * the one in a [`Validation`](Self::Validation);
    /// * `badDataFormat` for what does not decode;
    /// * `badAlg` for an algorithm, as the message names it, that is not served;
    /// * `signerNotTrusted` for a signer without a valid path;
    /// * `badMessageCheck` for all else that an operator refuses: a signature, a MAC, a KEM
    ///   ciphertext, for which RFC 9810 Section 5.1.3.4 has it, or a key. It does not say which, so
    ///   that a wrong MAC, a wrong password and a ciphertext for another key are answered alike.
    ///
    /// **`None` is not that there is no error**: it is no fault of the message's, or none to have
    /// the other side know of. An RNG or a buffer on this side failed, a message could not be
    /// made, or this is the other side's own refusal. To answer all the same it is `systemFailure`
    /// ([`lightweight::rejection_status`](crate::cmp::lightweight::rejection_status)).
    pub fn fail_info(&self) -> Option<u32> {
        use crate::cmp::status::PKIFailureInfo;
        match self {
            CMPError::Validation { fail_info, .. } => Some(*fail_info),
            CMPError::ASN1(e) if matches!(e.kind(), ErrorKind::InsufficientSize { .. }) => None,
            CMPError::ASN1(_) => Some(PKIFailureInfo::badDataFormat),
            #[cfg(any(
                feature = "ecdsa",
                feature = "lms",
                feature = "mldsa",
                feature = "rsa",
                feature = "slhdsa"
            ))]
            CMPError::SignerPath(_) => Some(PKIFailureInfo::signerNotTrusted),
            CMPError::PKIX(PKIXError::AlgorithmMismatch) => Some(PKIFailureInfo::badAlg),
            CMPError::PKIX(PKIXError::RNG(_) | PKIXError::InvalidForCreation(_)) => None,
            CMPError::PKIX(_)
            | CMPError::Signature(_)
            | CMPError::MAC(_)
            | CMPError::NotProtected
            | CMPError::Decapsulation(_) => Some(PKIFailureInfo::badMessageCheck),
            CMPError::InvalidForCreation(_)
            | CMPError::StoredTransaction
            | CMPError::CMS(_)
            | CMPError::Rejected
            | CMPError::Waiting
            | CMPError::RNG(_) => None,
        }
    }
}

impl core::fmt::Display for CMPError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CMPError::ASN1(e) => write!(f, "ASN.1: {e}"),
            CMPError::PKIX(e) => write!(f, "{e}"),
            CMPError::Signature(e) => write!(f, "signature: {e}"),
            CMPError::MAC(e) => write!(f, "MAC: {e}"),
            CMPError::InvalidForCreation(what) => write!(f, "cannot be created: {what}"),
            CMPError::NotProtected => f.write_str("the message is not protected"),
            CMPError::Validation { what, .. } => write!(f, "not valid: {what}"),
            CMPError::StoredTransaction => f.write_str("not the stored form of the operation"),
            CMPError::Rejected => f.write_str("the request was rejected"),
            CMPError::Waiting => f.write_str("the response is delayed"),
            CMPError::Decapsulation(e) => write!(f, "decapsulation: {e}"),
            #[cfg(any(
                feature = "ecdsa",
                feature = "lms",
                feature = "mldsa",
                feature = "rsa",
                feature = "slhdsa"
            ))]
            CMPError::SignerPath(e) => write!(f, "the signer's path: {e}"),
            CMPError::CMS(e) => write!(f, "CMS: {e}"),
            CMPError::RNG(e) => write!(f, "RNG: {e}"),
        }
    }
}

impl core::error::Error for CMPError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CMPError::ASN1(e) => Some(e),
            CMPError::PKIX(e) | CMPError::Decapsulation(e) => Some(e),
            CMPError::Signature(e) => Some(e),
            CMPError::MAC(e) => Some(e),
            #[cfg(any(
                feature = "ecdsa",
                feature = "lms",
                feature = "mldsa",
                feature = "rsa",
                feature = "slhdsa"
            ))]
            CMPError::SignerPath(e) => Some(e),
            CMPError::CMS(e) => Some(e),
            CMPError::RNG(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CMPError {
    fn from(e: Asn1Error) -> Self {
        CMPError::ASN1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CMPError {
    fn from(e: ValueError) -> Self {
        CMPError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

/// An operator's ASN.1, signature and MAC errors are the module's; the rest are the operator's.
impl From<PKIXError> for CMPError {
    fn from(e: PKIXError) -> Self {
        match e {
            PKIXError::ASN1(e) => CMPError::ASN1(e),
            PKIXError::Signature(e) => CMPError::Signature(e),
            PKIXError::MAC(e) => CMPError::MAC(e),
            e => CMPError::PKIX(e),
        }
    }
}
