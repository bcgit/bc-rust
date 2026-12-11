//! The module's error type.

use crate::PkixError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};

/// What can go wrong decoding or creating a certificate request message, or checking its
/// proof of possession.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CrmfError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints,
    /// or an output buffer was too small.
    Asn1(Asn1Error),
    /// A signer, verifier or MAC operator refused, or the proof did not verify.
    Operator(PkixError),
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
    /// `poposkInput` is authenticated by a `publicKeyMAC`, which the method asked does not
    /// verify.
    PublicKeyMac,
    /// A check that wants a `publicKeyMAC` was given a request without one.
    NoPublicKeyMac,
    /// A control or registration information value is there twice.
    RepeatedControl,
}

impl core::fmt::Display for CrmfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CrmfError::Asn1(e) => write!(f, "ASN.1: {e}"),
            CrmfError::Operator(e) => write!(f, "operator: {e}"),
            CrmfError::InvalidForCreation(what) => write!(f, "cannot be created: {what}"),
            CrmfError::NoProofOfPossession => f.write_str("no proof of possession"),
            CrmfError::ProofOfPossessionKind => {
                f.write_str("the proof of possession is of another kind")
            }
            CrmfError::PoposkInput => {
                f.write_str("poposkInput is present with a full template, or absent without")
            }
            CrmfError::PublicKeyMismatch => {
                f.write_str("the public key in poposkInput is not the template's")
            }
            CrmfError::PublicKeyMac => f.write_str("a publicKeyMAC is not verified here"),
            CrmfError::NoPublicKeyMac => f.write_str("the request has no publicKeyMAC"),
            CrmfError::RepeatedControl => f.write_str("a control is repeated"),
        }
    }
}

impl core::error::Error for CrmfError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CrmfError::Asn1(e) => Some(e),
            CrmfError::Operator(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CrmfError {
    fn from(e: Asn1Error) -> Self {
        CrmfError::Asn1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CrmfError {
    fn from(e: ValueError) -> Self {
        CrmfError::Asn1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

/// An operator's ASN.1 error is the module's; the rest are the operator's.
impl From<PkixError> for CrmfError {
    fn from(e: PkixError) -> Self {
        match e {
            PkixError::Asn1(e) => CrmfError::Asn1(e),
            e => CrmfError::Operator(e),
        }
    }
}
