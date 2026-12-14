//! The private Internet extensions of RFC 5280 Section 4.2.2: authority information access
//! and subject information access.

use crate::PKIXError;
use crate::asn1::{Asn1, OID, SequenceOf, SequenceOfIter, encode_to_slice};
use crate::x509::extensions::Extension;
use crate::x509::general_name::GeneralName;
use crate::x509::oid::{ID_PE_AUTHORITY_INFO_ACCESS, ID_PE_SUBJECT_INFO_ACCESS};

/// `AccessDescription ::= SEQUENCE { accessMethod OBJECT IDENTIFIER, accessLocation
/// GeneralName }` (RFC 5280 Section 4.2.2.1).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct AccessDescription<'a> {
    /// What is found there: [`ID_AD_OCSP`](crate::x509::oid::ID_AD_OCSP),
    /// [`ID_AD_CA_ISSUERS`](crate::x509::oid::ID_AD_CA_ISSUERS) and the like.
    pub access_method: OID<'a>,
    /// Where.
    pub access_location: GeneralName<'a>,
}

/// `AuthorityInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF AccessDescription` (RFC 5280
/// Section 4.2.2.1): a certificate extension, and a CRL extension (Section 5.2.7).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct AuthorityInfoAccess<'a>(pub SequenceOf<'a, AccessDescription<'a>>);

impl<'a> AuthorityInfoAccess<'a> {
    /// The descriptions, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, AccessDescription<'a>> {
        self.0.iter()
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no elements.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The descriptions of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(descriptions: &'a [AccessDescription<'a>]) -> Self {
        AuthorityInfoAccess(SequenceOf::from_slice(descriptions))
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    /// "Conforming CAs MUST mark this extension as non-critical."
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or there are no descriptions.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_PE_AUTHORITY_INFO_ACCESS, critical, der))
    }
}

/// `SubjectInfoAccessSyntax ::= SEQUENCE SIZE (1..MAX) OF AccessDescription` (RFC 5280
/// Section 4.2.2.2).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct SubjectInfoAccess<'a>(pub SequenceOf<'a, AccessDescription<'a>>);

impl<'a> SubjectInfoAccess<'a> {
    /// The descriptions, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, AccessDescription<'a>> {
        self.0.iter()
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no elements.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The descriptions of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(descriptions: &'a [AccessDescription<'a>]) -> Self {
        SubjectInfoAccess(SequenceOf::from_slice(descriptions))
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    /// "Conforming CAs MUST mark this extension as non-critical."
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or there are no descriptions.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_PE_SUBJECT_INFO_ACCESS, critical, der))
    }
}
