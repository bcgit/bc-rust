//! The module's error type.

use crate::PkixError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};

/// What can go wrong decoding, creating or checking a PKI message.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CmpError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints,
    /// or an output buffer was too small.
    Asn1(Asn1Error),
    /// A signer, verifier or MAC operator refused, or the protection did not verify.
    Operator(PkixError),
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
    /// The other side answered with an error message or a rejection.
    Rejected,
    /// The response is delayed (RFC 9483 Section 4.4): the status is `waiting`.
    Waiting,
    /// The random number generator failed.
    Rng(bouncycastle_core::errors::RNGError),
}

impl core::fmt::Display for CmpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CmpError::Asn1(e) => write!(f, "ASN.1: {e}"),
            CmpError::Operator(e) => write!(f, "operator: {e}"),
            CmpError::InvalidForCreation(what) => write!(f, "cannot be created: {what}"),
            CmpError::NotProtected => f.write_str("the message is not protected"),
            CmpError::Validation { what, .. } => write!(f, "not valid: {what}"),
            CmpError::Rejected => f.write_str("the request was rejected"),
            CmpError::Waiting => f.write_str("the response is delayed"),
            CmpError::Rng(e) => write!(f, "RNG: {e}"),
        }
    }
}

impl core::error::Error for CmpError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CmpError::Asn1(e) => Some(e),
            CmpError::Operator(e) => Some(e),
            CmpError::Rng(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CmpError {
    fn from(e: Asn1Error) -> Self {
        CmpError::Asn1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CmpError {
    fn from(e: ValueError) -> Self {
        CmpError::Asn1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

/// An operator's ASN.1 error is the module's; the rest are the operator's.
impl From<PkixError> for CmpError {
    fn from(e: PkixError) -> Self {
        match e {
            PkixError::Asn1(e) => CmpError::Asn1(e),
            e => CmpError::Operator(e),
        }
    }
}
