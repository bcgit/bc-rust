//! The module's error type.

use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use crate::cmc::BodyPartID;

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
        }
    }
}

impl core::error::Error for CMCError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            CMCError::ASN1(e) | CMCError::InvalidControlValue(_, e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for CMCError {
    fn from(e: Asn1Error) -> Self {
        CMCError::ASN1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for CMCError {
    fn from(e: ValueError) -> Self {
        CMCError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}
