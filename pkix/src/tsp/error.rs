//! The module's error type.

use crate::PKIXError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use crate::cms::CMSError;
use crate::tsp::PKIStatus;
use bouncycastle_core::errors::SignatureError;

/// What can go wrong decoding or creating a time-stamp message, checking a response against
/// its request, or verifying a token.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TSPError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated): a
    /// status or failure bit RFC 3161 Section 2.4.2 does not define, among others), or an
    /// output buffer was too small.
    ASN1(Asn1Error),
    /// The token's signed-data was refused by the `cms` module.
    CMS(CMSError),
    /// The TSA's certificate was refused, or an operator was.
    PKIX(PKIXError),
    /// A value RFC 3161 does not allow in a message being created; the text says which.
    InvalidForCreation(&'static str),
    /// The response's status is neither `granted` nor `grantedWithMods`; its `failInfo` and
    /// `statusString` say why.
    NotGranted(PKIStatus),
    /// The status is `granted` or `grantedWithMods` and there is no token (RFC 3161 Section
    /// 2.4.2: "a TimeStampToken MUST be present").
    MissingToken,
    /// The status is another and there is a token ("a TimeStampToken MUST NOT be present").
    UnexpectedToken,
    /// The signed-data's content type is not `id-ct-TSTInfo` (RFC 3161 Section 2.4.2).
    NotTimeStampToken,
    /// The token does not have exactly one signer: it "MUST NOT contain any signatures other
    /// than the signature of the TSA".
    SignerCount,
    /// The `TSTInfo` version is not 1.
    UnsupportedVersion,
    /// The token's `messageImprint` is not the request's, or not the digest it was checked
    /// against.
    MessageImprintMismatch,
    /// The request carried a nonce and the token's is absent or another.
    NonceMismatch,
    /// The request named a policy and the token's is another, or a `TSTInfo` was asked for
    /// under a policy other than the request's.
    PolicyMismatch,
    /// The signer has neither a signing-certificate nor a signing-certificate-v2 signed
    /// attribute, or the attribute lists no certificate.
    MissingSigningCertificate,
    /// The signer has two signing-certificate attributes of one kind (RFC 2634 Section 5.4:
    /// "A SignerInfo MUST NOT include multiple instances of the SigningCertificate
    /// attribute").
    RepeatedSigningCertificate,
    /// The first certificate identifier of a signing-certificate attribute does not match
    /// the TSA's certificate: its hash, or the issuer and serial number where given.
    SigningCertificateMismatch,
    /// The certificate identifier's hash algorithm is not one verification accepts.
    CertificateHashAlgorithm,
    /// The TSA certificate's extended key usage extension is absent, not critical, or names
    /// anything but `id-kp-timeStamping` alone (RFC 3161 Section 2.3).
    ExtendedKeyUsage,
    /// The signature did not verify, or could not be made.
    Signature(SignatureError),
    /// The RNG a nonce was drawn from failed.
    RNG(bouncycastle_core::errors::RNGError),
}

impl core::fmt::Display for TSPError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            TSPError::ASN1(e) => return write!(f, "ASN.1: {e}"),
            TSPError::CMS(e) => return write!(f, "{e}"),
            TSPError::PKIX(e) => return write!(f, "{e}"),
            TSPError::InvalidForCreation(what) => return write!(f, "cannot be created: {what}"),
            TSPError::NotGranted(status) => return write!(f, "not granted: {status:?}"),
            TSPError::Signature(e) => return write!(f, "signature: {e}"),
            TSPError::RNG(e) => return write!(f, "RNG: {e:?}"),
            TSPError::MissingToken => "granted, and no token",
            TSPError::UnexpectedToken => "not granted, and a token",
            TSPError::NotTimeStampToken => "the content is not a TSTInfo",
            TSPError::SignerCount => "not exactly one signer",
            TSPError::UnsupportedVersion => "the TSTInfo version is not 1",
            TSPError::MessageImprintMismatch => "the message imprint is another",
            TSPError::NonceMismatch => "the nonce is not the request's",
            TSPError::PolicyMismatch => "the policy is not the request's",
            TSPError::MissingSigningCertificate => "no signing-certificate attribute",
            TSPError::RepeatedSigningCertificate => "two signing-certificate attributes",
            TSPError::SigningCertificateMismatch => {
                "the signing-certificate attribute names another certificate"
            }
            TSPError::CertificateHashAlgorithm => "the certificate hash algorithm is not accepted",
            TSPError::ExtendedKeyUsage => {
                "the TSA certificate's extended key usage is not a critical id-kp-timeStamping alone"
            }
        })
    }
}

impl core::error::Error for TSPError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            TSPError::ASN1(e) => Some(e),
            TSPError::CMS(e) => Some(e),
            TSPError::PKIX(e) => Some(e),
            TSPError::Signature(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for TSPError {
    fn from(e: Asn1Error) -> Self {
        TSPError::ASN1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for TSPError {
    fn from(e: ValueError) -> Self {
        TSPError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

impl From<CMSError> for TSPError {
    fn from(e: CMSError) -> Self {
        match e {
            CMSError::ASN1(e) => TSPError::ASN1(e),
            CMSError::Signature(e) => TSPError::Signature(e),
            other => TSPError::CMS(other),
        }
    }
}

impl From<PKIXError> for TSPError {
    fn from(e: PKIXError) -> Self {
        match e {
            PKIXError::ASN1(e) => TSPError::ASN1(e),
            PKIXError::Signature(e) => TSPError::Signature(e),
            other => TSPError::PKIX(other),
        }
    }
}
