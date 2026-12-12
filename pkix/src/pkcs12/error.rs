//! The module's error type.

use crate::PKIXError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};

/// What can go wrong reading or creating a PKCS #12 file.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PKCS12Error {
    /// The ASN.1 layer refused the encoding, or an output buffer was too small.
    ASN1(Asn1Error),
    /// A MAC or encryption operator refused, the MAC did not verify, or a decryption
    /// failed: a wrong password is reported here.
    Operator(PKIXError),
    /// A value that cannot go into a file being created; the text says which.
    InvalidForCreation(&'static str),
    /// `version` is not 3.
    UnsupportedVersion,
    /// `authSafe` is not of type data: the file is in public-key integrity mode, which is
    /// not served.
    NotPasswordIntegrity,
    /// The file has no `macData`, so nothing vouches for its contents.
    NoMAC,
    /// The password is longer than
    /// [`MAX_PASSWORD_LEN`](crate::pkcs12::MAX_PASSWORD_LEN) octets of UTF-8.
    PasswordTooLong,
    /// The content, bag, certificate or CRL is not of the type asked for.
    TypeMismatch,
    /// An attribute that must have one value has none or several.
    AttributeValueCount,
    /// No key in the file has the friendly name asked for.
    KeyNotFound,
    /// No certificate in the file has the friendly name asked for, nor the local key
    /// identifier of a key that has it.
    CertificateNotFound,
}

impl From<Asn1Error> for PKCS12Error {
    fn from(e: Asn1Error) -> Self {
        PKCS12Error::ASN1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for PKCS12Error {
    fn from(e: ValueError) -> Self {
        PKCS12Error::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

/// An operator's ASN.1 error is the module's; the rest are the operator's.
impl From<PKIXError> for PKCS12Error {
    fn from(e: PKIXError) -> Self {
        match e {
            PKIXError::ASN1(e) => PKCS12Error::ASN1(e),
            e => PKCS12Error::Operator(e),
        }
    }
}

impl core::fmt::Display for PKCS12Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PKCS12Error::ASN1(e) => write!(f, "ASN.1: {e}"),
            PKCS12Error::Operator(e) => write!(f, "{e}"),
            PKCS12Error::InvalidForCreation(what) => write!(f, "not valid in a new file: {what}"),
            PKCS12Error::UnsupportedVersion => f.write_str("the PFX version is not 3"),
            PKCS12Error::NotPasswordIntegrity => {
                f.write_str("the file is not in password integrity mode")
            }
            PKCS12Error::NoMAC => f.write_str("the file has no MAC"),
            PKCS12Error::PasswordTooLong => f.write_str("the password is too long"),
            PKCS12Error::TypeMismatch => f.write_str("not of the type asked for"),
            PKCS12Error::AttributeValueCount => {
                f.write_str("an attribute does not have exactly one value")
            }
            PKCS12Error::KeyNotFound => f.write_str("no key has the name asked for"),
            PKCS12Error::CertificateNotFound => {
                f.write_str("no certificate has the name asked for")
            }
        }
    }
}

impl core::error::Error for PKCS12Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            PKCS12Error::ASN1(e) => Some(e),
            PKCS12Error::Operator(e) => Some(e),
            _ => None,
        }
    }
}
