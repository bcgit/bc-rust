//! The object identifiers of RFC 4998 Appendix A, arc by arc, and the errors' text.
#![cfg(feature = "digest")]

use bouncycastle_pkix::asn1::{Error as Asn1Error, ErrorKind};
use bouncycastle_pkix::ers::{ERSError, oid};
use bouncycastle_pkix::tsp::TSPError;

#[test]
fn the_identifiers_are_those_of_appendix_a() {
    assert_eq!(oid::ID_AA_ER_INTERNAL.to_string(), "1.2.840.113549.1.9.16.2.49");
    assert_eq!(oid::ID_AA_ER_EXTERNAL.to_string(), "1.2.840.113549.1.9.16.2.50");
}

#[test]
fn errors_say_what_they_are() {
    use core::error::Error;
    let asn1 = Asn1Error::new(ErrorKind::TrailingData, 3);
    let cases = [
        (ERSError::InvalidForCreation("why"), "cannot be created: why"),
        (ERSError::UnsupportedVersion, "the evidence record version is not 1"),
        (ERSError::NoArchiveTimeStamp, "an empty archive time-stamp sequence or chain"),
        (ERSError::UnsupportedDigestAlgorithm, "the digest algorithm is not supported"),
        (ERSError::DigestAlgorithmMismatch, "the digest algorithm is another"),
        (ERSError::EmptyHashtree, "an empty reduced hash tree or hash value list"),
        (ERSError::HashValueLength, "a hash value is not of the digest's length"),
        (ERSError::HashListTooLong, "a hash value list is too long to verify without alloc"),
        (ERSError::DataObjectNotCovered, "the data object is not covered"),
        (ERSError::NotTheDataGroup, "the first hash value list holds other data objects"),
        (ERSError::TimeStampNotCovered, "the time-stamp before is not covered"),
        (ERSError::RootHashMismatch, "the root hash value is not the time-stamp's"),
        (ERSError::TimeStampOrder, "the time-stamps are not in ascending order"),
        (ERSError::DataObjectUnreadable, "the data object could not be read"),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
        assert!(error.source().is_none());
    }
    let error = ERSError::from(asn1.clone());
    assert_eq!(error, ERSError::ASN1(asn1.clone()));
    assert!(error.to_string().starts_with("ASN.1: ") && error.source().is_some());
    // A time-stamp's ASN.1 error is this module's; its others are kept as they are.
    assert_eq!(ERSError::from(TSPError::ASN1(asn1.clone())), ERSError::ASN1(asn1));
    let error = ERSError::from(TSPError::SignerCount);
    assert_eq!(error, ERSError::TSP(TSPError::SignerCount));
    assert_eq!(error.to_string(), "time-stamp: not exactly one signer");
    assert!(error.source().is_some());
}
