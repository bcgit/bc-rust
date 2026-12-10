//! The module's error type.

use crate::PkixError;
use crate::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use crate::cms::CmsError;
use crate::tsp::PKIStatus;
use bouncycastle_core::errors::SignatureError;

/// What can go wrong decoding or creating a time-stamp message, checking a response against
/// its request, or verifying a token.
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TspError {
    /// The ASN.1 layer refused the encoding, a value broke one of the syntax's constraints
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated): a
    /// status or failure bit RFC 3161 Section 2.4.2 does not define, among others), or an
    /// output buffer was too small.
    Asn1(Asn1Error),
    /// The token's signed-data was refused by the `cms` module.
    Cms(CmsError),
    /// The TSA's certificate was refused by the `x509` module.
    X509(PkixError),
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
    Rng(bouncycastle_core::errors::RNGError),
}

impl core::fmt::Display for TspError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            TspError::Asn1(e) => return write!(f, "ASN.1: {e}"),
            TspError::Cms(e) => return write!(f, "{e}"),
            TspError::X509(e) => return write!(f, "{e}"),
            TspError::InvalidForCreation(what) => return write!(f, "cannot be created: {what}"),
            TspError::NotGranted(status) => return write!(f, "not granted: {status:?}"),
            TspError::Signature(e) => return write!(f, "signature: {e}"),
            TspError::Rng(e) => return write!(f, "RNG: {e:?}"),
            TspError::MissingToken => "granted, and no token",
            TspError::UnexpectedToken => "not granted, and a token",
            TspError::NotTimeStampToken => "the content is not a TSTInfo",
            TspError::SignerCount => "not exactly one signer",
            TspError::UnsupportedVersion => "the TSTInfo version is not 1",
            TspError::MessageImprintMismatch => "the message imprint is another",
            TspError::NonceMismatch => "the nonce is not the request's",
            TspError::PolicyMismatch => "the policy is not the request's",
            TspError::MissingSigningCertificate => "no signing-certificate attribute",
            TspError::RepeatedSigningCertificate => "two signing-certificate attributes",
            TspError::SigningCertificateMismatch => {
                "the signing-certificate attribute names another certificate"
            }
            TspError::CertificateHashAlgorithm => "the certificate hash algorithm is not accepted",
            TspError::ExtendedKeyUsage => "the TSA certificate's extended key usage",
        })
    }
}

impl core::error::Error for TspError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            TspError::Asn1(e) => Some(e),
            TspError::Cms(e) => Some(e),
            TspError::X509(e) => Some(e),
            TspError::Signature(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Asn1Error> for TspError {
    fn from(e: Asn1Error) -> Self {
        TspError::Asn1(e)
    }
}

/// A value that could not be built, reported at offset 0.
impl From<ValueError> for TspError {
    fn from(e: ValueError) -> Self {
        TspError::Asn1(Asn1Error::new(ErrorKind::InvalidValue(e), 0))
    }
}

impl From<CmsError> for TspError {
    fn from(e: CmsError) -> Self {
        match e {
            CmsError::Asn1(e) => TspError::Asn1(e),
            CmsError::Signature(e) => TspError::Signature(e),
            other => TspError::Cms(other),
        }
    }
}

impl From<PkixError> for TspError {
    fn from(e: PkixError) -> Self {
        match e {
            PkixError::Asn1(e) => TspError::Asn1(e),
            PkixError::Signature(e) => TspError::Signature(e),
            other => TspError::X509(other),
        }
    }
}
