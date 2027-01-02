//! Who signed a PKI message: RFC 9483 Sections 3.1, 3.3 and 3.5.

use crate::asn1::OctetString;
use crate::cmp::error::CMPError;
use crate::cmp::message::PKIMessage;
use crate::cmp::oid::ID_KEM_BASED_MAC;
use crate::cmp::status::PKIFailureInfo;
use crate::x509::{Certificate, GeneralName};

#[cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
mod path;

/// The subject key identifier of `certificate`, if it has one.
pub(in crate::cmp) fn subject_key_identifier<'a>(
    certificate: &Certificate<'a>,
) -> Result<Option<OctetString<'a>>, CMPError> {
    let extensions = certificate.extensions();
    Ok(extensions.map(|e| e.subject_key_identifier()).transpose()?.flatten())
}

impl<'a> PKIMessage<'a> {
    /// Whether the protection is a MAC by its algorithm; nothing is verified.
    /// [`CMPError::NotProtected`] if there is none.
    #[cfg(any(
        feature = "ecdsa",
        feature = "lms",
        feature = "mac",
        feature = "mldsa",
        feature = "rsa",
        feature = "slhdsa"
    ))]
    pub(in crate::cmp) fn is_mac_protected(&self) -> Result<bool, CMPError> {
        let (Some(_), Some(algorithm)) = (&self.protection, &self.header().protection_alg) else {
            return Err(CMPError::NotProtected);
        };
        // RFC 9810 Section 5.1.3, RFC 9481 Section 6.1: PasswordBasedMac, PBMAC1, the DH-based and
        // the KEM-based MAC.
        Ok([
            crate::asn1::oid!("1.2.840.113533.7.66.13"),
            crate::asn1::oid!("1.2.840.113549.1.5.14"),
            crate::cmp::oid::ID_DH_BASED_MAC,
            ID_KEM_BASED_MAC,
        ]
        .contains(&algorithm.algorithm))
    }

    /// The certificate that the message brings as its protection certificate, the first in
    /// `extraCerts` (RFC 9483 Section 3.3); `None` if it brings none.
    ///
    /// **It is a claim**: the protection does not cover `extraCerts`, and nothing is checked here.
    /// `verify_signed_by_sender` checks it.
    ///
    /// # Errors
    /// [`CMPError::ASN1`] if the certificate does not decode.
    pub fn protection_certificate(&self) -> Result<Option<Certificate<'a>>, CMPError> {
        let first = self.extra_certs.as_ref().and_then(|certificates| certificates.iter().next());
        Ok(first.transpose()?)
    }

    /// Checks **only** that the header names `certificate` as its sender's: `sender` is the
    /// certificate's subject, which is not empty, and `senderKID` its subject key identifier, or
    /// absent where it has none (RFC 9483 Section 3.1). Under a KEM-based MAC `senderKID` may be
    /// absent in any case: RFC 9810 Section 5.1.1 has it that it "SHOULD be used".
    ///
    /// The protection and the certificate are not checked, so that this by itself says nothing
    /// about who sent the message. For a signed one `verify_signed_by_sender` does all of it. For
    /// one under a KEM-based MAC it is the check to make after `KemBasedMacVerifier::verify`, with
    /// the certificate of the holder, which the MAC does not connect with the `sender`.
    ///
    /// # Errors
    /// [`CMPError::Validation`] with `badMessageCheck` if either names another, and
    /// [`CMPError::ASN1`] if the certificate's extension does not decode.
    pub fn check_header_names(&self, certificate: &Certificate<'_>) -> Result<(), CMPError> {
        let refused =
            |what| CMPError::Validation { fail_info: PKIFailureInfo::badMessageCheck, what };
        let header = self.header();
        let subject = certificate.subject();
        if !matches!(&header.sender, GeneralName::DirectoryName(name) if name.matches_non_empty(subject))
        {
            return Err(refused("the sender is not the protection certificate's subject"));
        }
        let kem_based =
            header.protection_alg.as_ref().is_some_and(|alg| alg.algorithm == ID_KEM_BASED_MAC);
        let absent = header.sender_kid.is_none() && kem_based;
        if !absent && header.sender_kid != subject_key_identifier(certificate)? {
            return Err(refused("the senderKID is not the protection certificate's"));
        }
        Ok(())
    }
}
