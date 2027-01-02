//! The module's error type.

use crate::PKIXError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};

/// What can go wrong decoding or creating a certificate request message, or checking its
/// proof of possession.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CRMFError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints,
    /// or an output buffer was too small.
    ASN1(Asn1Error),
    /// A signer, verifier or MAC operator refused.
    PKIX(PKIXError),
    /// A value RFC 4211 does not allow in a message being created; the text says which.
    InvalidForCreation(&'static str),
    /// The request has no proof of possession.
    NoProofOfPossession,
    /// The proof of possession is not of the kind asked about.
    ProofOfPossessionKind,
    /// `poposkInput` is present where the template has both the subject and the public key,
    /// or absent where it lacks one (RFC 4211 Section 4.1).
    PoposkInput,
    /// The public key in `poposkInput` is not the template's ("This MUST be exactly the same
    /// value as is contained in the certificate template").
    PublicKeyMismatch,
    /// The template lacks the subject or the public key, and the proof is a MAC over a `certReq`
    /// "which must include both" (RFC 4211 Section 4.2).
    IncompleteTemplate,
    /// `poposkInput` is authenticated by a `publicKeyMAC`, which the method asked does not
    /// verify.
    PublicKeyMAC,
    /// A check that wants a `publicKeyMAC` was given a request without one.
    NoPublicKeyMAC,
    /// A control or registration information value is there twice.
    RepeatedControl,
    /// The signature did not verify, or could not be made.
    Signature(bouncycastle_core::errors::SignatureError),
    /// The MAC did not verify, or could not be made.
    MAC(bouncycastle_core::errors::MACError),
}

impl core::fmt::Display for CRMFError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CRMFError::ASN1(e) => write!(f, "ASN.1: {e}"),
            CRMFError::PKIX(e) => write!(f, "{e}"),
            CRMFError::Signature(e) => write!(f, "signature: {e}"),
            CRMFError::MAC(e) => write!(f, "MAC: {e}"),
            CRMFError::InvalidForCreation(what) => write!(f, "cannot be created: {what}"),
            CRMFError::NoProofOfPossession => f.write_str("no proof of possession"),
            CRMFError::ProofOfPossessionKind => {
                f.write_str("the proof of possession is of another kind")
            }
            CRMFError::PoposkInput => {
                f.write_str("poposkInput is present with a full template, or absent without")
            }
            CRMFError::PublicKeyMismatch => {
                f.write_str("the public key in poposkInput is not the template's")
            }
            CRMFError::IncompleteTemplate => {
                f.write_str("the template does not have both the subject and the public key")
            }
            CRMFError::PublicKeyMAC => f.write_str("a publicKeyMAC is not verified here"),
            CRMFError::NoPublicKeyMAC => f.write_str("the request has no publicKeyMAC"),
            CRMFError::RepeatedControl => f.write_str("a control is repeated"),
        }
    }
}

impl core::error::Error for CRMFError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CRMFError::ASN1(e) => Some(e),
            CRMFError::PKIX(e) => Some(e),
            CRMFError::Signature(e) => Some(e),
            CRMFError::MAC(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CRMFError {
    fn from(e: Asn1Error) -> Self {
        CRMFError::ASN1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CRMFError {
    fn from(e: ValueError) -> Self {
        CRMFError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

/// An operator's ASN.1, signature and MAC errors are the module's; the rest are the operator's.
impl From<PKIXError> for CRMFError {
    fn from(e: PKIXError) -> Self {
        match e {
            PKIXError::ASN1(e) => CRMFError::ASN1(e),
            PKIXError::Signature(e) => CRMFError::Signature(e),
            PKIXError::MAC(e) => CRMFError::MAC(e),
            e => CRMFError::PKIX(e),
        }
    }
}
