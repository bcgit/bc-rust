//! The module's error type.

use crate::PKIXError;
use crate::asn1::Error as Asn1Error;

/// What can go wrong reading or writing a BCFKS key store.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BCFKSError {
    /// The ASN.1 layer refused the encoding, or an output buffer was too small.
    ASN1(Asn1Error),
    /// An operator refused, the MAC or the signature did not verify, or a decryption
    /// failed: a wrong password is reported here.
    PKIX(PKIXError),
    /// A value that cannot go into a store being written; the text says which.
    InvalidForCreation(&'static str),
    /// `version` is not 1.
    UnsupportedVersion,
    /// The integrity check is not of the kind asked for: a signature where a MAC was to
    /// be verified, or a MAC where a signature was.
    IntegrityCheckMismatch,
    /// The integrity algorithm inside the store's data is not the one its integrity check
    /// names.
    IntegrityAlgorithmMismatch,
    /// The signature's certificates were asked for and the store has none.
    NoCertificates,
    /// The caller did not accept the signature's certificates.
    CertificatesNotAccepted,
    /// An entry's `type` is not one of the six the format has.
    UnknownEntryType,
    /// Two entries have the same alias.
    DuplicateAlias,
    /// The store has more entries than its aliases can be compared for at its length.
    TooManyEntries,
    /// The entry is not of the type asked for.
    TypeMismatch,
}

impl From<Asn1Error> for BCFKSError {
    fn from(e: Asn1Error) -> Self {
        BCFKSError::ASN1(e)
    }
}

/// An operator's ASN.1 error is the module's; the rest are the operator's.
impl From<PKIXError> for BCFKSError {
    fn from(e: PKIXError) -> Self {
        match e {
            PKIXError::ASN1(e) => BCFKSError::ASN1(e),
            e => BCFKSError::PKIX(e),
        }
    }
}

impl core::fmt::Display for BCFKSError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BCFKSError::ASN1(e) => write!(f, "ASN.1: {e}"),
            BCFKSError::PKIX(e) => write!(f, "{e}"),
            BCFKSError::InvalidForCreation(what) => write!(f, "not valid in a new store: {what}"),
            BCFKSError::UnsupportedVersion => f.write_str("the store's version is not 1"),
            BCFKSError::IntegrityCheckMismatch => {
                f.write_str("the store's integrity check is not of the kind asked for")
            }
            BCFKSError::IntegrityAlgorithmMismatch => f.write_str(
                "the integrity algorithm in the store's data is not its integrity check's",
            ),
            BCFKSError::NoCertificates => f.write_str("the signature has no certificates"),
            BCFKSError::CertificatesNotAccepted => {
                f.write_str("the signature's certificates were not accepted")
            }
            BCFKSError::UnknownEntryType => f.write_str("an entry is of an unknown type"),
            BCFKSError::DuplicateAlias => f.write_str("two entries have the same alias"),
            BCFKSError::TooManyEntries => f.write_str("the store has too many entries"),
            BCFKSError::TypeMismatch => f.write_str("not of the type asked for"),
        }
    }
}

impl core::error::Error for BCFKSError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            BCFKSError::ASN1(e) => Some(e),
            BCFKSError::PKIX(e) => Some(e),
            _ => None,
        }
    }
}
