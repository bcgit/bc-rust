//! The module's error type.

use crate::asn1::Error as Asn1Error;
use crate::tsp::TSPError;

/// What can go wrong decoding, verifying, creating or renewing an evidence record.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ERSError {
    /// The ASN.1 layer refused the encoding, or an output buffer was too small.
    ASN1(Asn1Error),
    /// A `timeStamp` field is not a time-stamp token the `tsp` module reads.
    TSP(TSPError),
    /// A value RFC 4998 does not allow in a structure being created; the text says which.
    InvalidForCreation(&'static str),
    /// The record's version is not 1.
    UnsupportedVersion,
    /// The archive time-stamp sequence, or one of its chains, is empty.
    NoArchiveTimeStamp,
    /// A hash tree's digest algorithm is none of the hashes this module computes.
    UnsupportedDigestAlgorithm,
    /// An archive time-stamp's digest algorithm is not its time-stamp's, or not that of
    /// the chain it is in.
    DigestAlgorithmMismatch,
    /// A reduced hash tree has no list, or a list has no hash value.
    EmptyHashtree,
    /// A hash value in a reduced hash tree is not of its digest algorithm's length.
    HashValueLength,
    /// A hash value list is longer than [`MAX_HASH_LIST_LEN`](crate::ers::MAX_HASH_LIST_LEN),
    /// in a build without `alloc`.
    HashListTooLong,
    /// A data object's hash value is not in the first list of an archive time-stamp that
    /// must cover it, or is not what its time-stamp is over.
    DataObjectNotCovered,
    /// The first list of the initial archive time-stamp holds hash values of other data
    /// objects than the group's.
    NotTheDataGroup,
    /// An archive time-stamp made by time-stamp renewal does not cover the time-stamp
    /// before it.
    TimeStampNotCovered,
    /// The root of a reduced hash tree is not what its time-stamp is over.
    RootHashMismatch,
    /// An archive time-stamp is earlier than the one before it.
    TimeStampOrder,
    /// A data object could not be read.
    DataObjectUnreadable,
}

impl core::fmt::Display for ERSError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ERSError::ASN1(e) => return write!(f, "ASN.1: {e}"),
            ERSError::TSP(e) => return write!(f, "time-stamp: {e}"),
            ERSError::InvalidForCreation(what) => return write!(f, "cannot be created: {what}"),
            ERSError::UnsupportedVersion => "the evidence record version is not 1",
            ERSError::NoArchiveTimeStamp => "an empty archive time-stamp sequence or chain",
            ERSError::UnsupportedDigestAlgorithm => "the digest algorithm is not supported",
            ERSError::DigestAlgorithmMismatch => "the digest algorithm is another",
            ERSError::EmptyHashtree => "an empty reduced hash tree or hash value list",
            ERSError::HashValueLength => "a hash value is not of the digest's length",
            ERSError::HashListTooLong => "a hash value list is too long to verify without alloc",
            ERSError::DataObjectNotCovered => "the data object is not covered",
            ERSError::NotTheDataGroup => "the first hash value list holds other data objects",
            ERSError::TimeStampNotCovered => "the time-stamp before is not covered",
            ERSError::RootHashMismatch => "the root hash value is not the time-stamp's",
            ERSError::TimeStampOrder => "the time-stamps are not in ascending order",
            ERSError::DataObjectUnreadable => "the data object could not be read",
        })
    }
}

impl core::error::Error for ERSError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            ERSError::ASN1(e) => Some(e),
            ERSError::TSP(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for ERSError {
    fn from(e: Asn1Error) -> Self {
        ERSError::ASN1(e)
    }
}

impl From<TSPError> for ERSError {
    fn from(e: TSPError) -> Self {
        match e {
            TSPError::ASN1(e) => ERSError::ASN1(e),
            other => ERSError::TSP(other),
        }
    }
}
