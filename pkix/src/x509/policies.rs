//! The policy extensions of RFC 5280: certificate policies (Section 4.2.1.4), policy mappings
//! (Section 4.2.1.5) and policy constraints (Section 4.2.1.11). Inhibit anyPolicy (Section
//! 4.2.1.14) is an INTEGER and has no type of its own.

use crate::PkixError;
use crate::asn1::{
    Any, Asn1, BmpString, Config, Decode, Ia5String, Int, Oid, SequenceOf, SequenceOfIter,
    SliceReader, Utf8String, VisibleString, encode_to_slice,
};
use crate::x509::extensions::Extension;
use crate::x509::oid::{
    ID_CE_CERTIFICATE_POLICIES, ID_CE_POLICY_CONSTRAINTS, ID_CE_POLICY_MAPPINGS, ID_QT_CPS,
    ID_QT_UNOTICE,
};

/// `CertificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation` (RFC 5280 Section
/// 4.2.1.4).
///
/// "A certificate policy OID MUST NOT appear more than once in a certificate policies
/// extension": a repeated `policyIdentifier` is refused on decode and encode.
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)", validate = no_repeated_policy)]
pub struct CertificatePolicies<'a>(pub SequenceOf<'a, PolicyInformation<'a>>);

// An element that does not decode is left to surface, with its own error, when it is read.
fn no_repeated_policy(policies: &CertificatePolicies<'_>) -> bool {
    for (i, a) in policies.iter().enumerate() {
        let Ok(a) = a else { return true };
        for b in policies.iter().skip(i + 1) {
            let Ok(b) = b else { return true };
            if a.policy_identifier == b.policy_identifier {
                return false;
            }
        }
    }
    true
}

impl<'a> CertificatePolicies<'a> {
    /// The policies, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, PolicyInformation<'a>> {
        self.0.iter()
    }

    /// The policies of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(policies: &'a [PolicyInformation<'a>]) -> Self {
        CertificatePolicies(SequenceOf::from_slice(policies))
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `scratch` is too small or the value breaks a rule above.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PkixError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_CERTIFICATE_POLICIES, critical, der))
    }
}

/// `PolicyInformation ::= SEQUENCE { policyIdentifier CertPolicyId, policyQualifiers SEQUENCE
/// SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL }` (RFC 5280 Section 4.2.1.4).
#[derive(Asn1, Clone, Debug)]
pub struct PolicyInformation<'a> {
    /// The policy, [`ANY_POLICY`](crate::x509::oid::ANY_POLICY) for every one.
    pub policy_identifier: Oid<'a>,
    /// The policy's qualifiers.
    #[asn1(constraint = "SIZE (1..MAX)")]
    pub policy_qualifiers: Option<SequenceOf<'a, PolicyQualifierInfo<'a>>>,
}

impl<'a> PolicyInformation<'a> {
    /// A policy with no qualifiers.
    pub const fn new(policy_identifier: Oid<'a>) -> Self {
        PolicyInformation { policy_identifier, policy_qualifiers: None }
    }

    /// With the qualifiers of a slice, which must not be empty, borrowed from it.
    pub const fn with_qualifiers(mut self, qualifiers: &'a [PolicyQualifierInfo<'a>]) -> Self {
        self.policy_qualifiers = Some(SequenceOf::from_slice(qualifiers));
        self
    }

    /// The qualifiers, in order; none when the field is absent.
    pub fn qualifiers(
        &self,
    ) -> impl Iterator<Item = Result<PolicyQualifierInfo<'a>, PkixError>> + '_ {
        let qualifiers = self.policy_qualifiers.as_ref().map(|qualifiers| qualifiers.iter());
        qualifiers.into_iter().flatten().map(|qualifier| qualifier.map_err(PkixError::from))
    }
}

/// `PolicyQualifierInfo ::= SEQUENCE { policyQualifierId PolicyQualifierId, qualifier ANY
/// DEFINED BY policyQualifierId }` (RFC 5280 Section 4.2.1.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PolicyQualifierInfo<'a> {
    /// The kind of qualifier: [`ID_QT_CPS`] or [`ID_QT_UNOTICE`] in this profile.
    pub policy_qualifier_id: Oid<'a>,
    /// The qualifier, as encoded.
    pub qualifier: Any<'a>,
}

impl<'a> PolicyQualifierInfo<'a> {
    /// A CPS pointer qualifier, its DER encoded into `scratch` and borrowed from it.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `scratch` is too small.
    pub fn from_cps_uri(uri: &Ia5String<'_>, scratch: &'a mut [u8]) -> Result<Self, PkixError> {
        let der = encode_to_slice(uri, scratch)?;
        Ok(PolicyQualifierInfo { policy_qualifier_id: ID_QT_CPS, qualifier: Any::from_der(der)? })
    }

    /// A user notice qualifier, its DER encoded into `scratch` and borrowed from it.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `scratch` is too small.
    pub fn from_user_notice(
        notice: &UserNotice<'_>,
        scratch: &'a mut [u8],
    ) -> Result<Self, PkixError> {
        let der = encode_to_slice(notice, scratch)?;
        Ok(PolicyQualifierInfo {
            policy_qualifier_id: ID_QT_UNOTICE,
            qualifier: Any::from_der(der)?,
        })
    }

    /// The URI of a CPS pointer qualifier; `None` for another kind.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if the qualifier is not a DER `IA5String`.
    pub fn cps_uri(&self) -> Result<Option<Ia5String<'a>>, PkixError> {
        self.qualifier_as(&ID_QT_CPS)
    }

    /// The notice of a user notice qualifier; `None` for another kind.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if the qualifier is not a DER `UserNotice`.
    pub fn user_notice(&self) -> Result<Option<UserNotice<'a>>, PkixError> {
        self.qualifier_as(&ID_QT_UNOTICE)
    }

    fn qualifier_as<T: Decode<'a>>(&self, id: &Oid<'_>) -> Result<Option<T>, PkixError> {
        if self.policy_qualifier_id != *id {
            return Ok(None);
        }
        let mut reader = SliceReader::new(self.qualifier.raw(), &Config::DER);
        let value = reader.read::<T>()?;
        reader.finish()?;
        Ok(Some(value))
    }
}

/// `UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL, explicitText DisplayText
/// OPTIONAL }` (RFC 5280 Section 4.2.1.4).
#[derive(Asn1, Clone, Debug)]
pub struct UserNotice<'a> {
    /// A notice the organization has numbered; "Conforming CAs SHOULD NOT use" it.
    pub notice_ref: Option<NoticeReference<'a>>,
    /// The statement itself.
    pub explicit_text: Option<DisplayText<'a>>,
}

/// `NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers SEQUENCE OF
/// INTEGER }` (RFC 5280 Section 4.2.1.4).
#[derive(Asn1, Clone, Debug)]
pub struct NoticeReference<'a> {
    /// The organization whose notices are numbered.
    pub organization: DisplayText<'a>,
    /// Which of its notices.
    pub notice_numbers: SequenceOf<'a, Int<'a>>,
}

/// `DisplayText ::= CHOICE { ia5String IA5String (SIZE (1..200)), visibleString VisibleString
/// (SIZE (1..200)), bmpString BMPString (SIZE (1..200)), utf8String UTF8String (SIZE
/// (1..200)) }` (RFC 5280 Section 4.2.1.4).
///
/// The size is not checked: "some non-conforming CAs exceed this limit. Therefore,
/// certificate users SHOULD gracefully handle explicitText with more than 200 characters."
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub enum DisplayText<'a> {
    /// `ia5String IA5String`.
    Ia5String(Ia5String<'a>),
    /// `visibleString VisibleString`.
    VisibleString(VisibleString<'a>),
    /// `bmpString BMPString`.
    BmpString(BmpString<'a>),
    /// `utf8String UTF8String`, the one "Conforming CAs SHOULD use" for `explicitText`.
    Utf8String(Utf8String<'a>),
}

impl<'a> DisplayText<'a> {
    /// The text of every alternative but `bmpString`, whose characters are not `str`.
    pub fn as_str(&self) -> Option<&'a str> {
        match self {
            DisplayText::Ia5String(s) => Some(s.as_str()),
            DisplayText::VisibleString(s) => Some(s.as_str()),
            DisplayText::Utf8String(s) => Some(s.as_str()),
            DisplayText::BmpString(_) => None,
        }
    }
}

/// One element of [`PolicyMappings`]: `SEQUENCE { issuerDomainPolicy CertPolicyId,
/// subjectDomainPolicy CertPolicyId }` (RFC 5280 Section 4.2.1.5).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PolicyMapping<'a> {
    /// The issuing CA's policy.
    pub issuer_domain_policy: Oid<'a>,
    /// The subject CA's policy that the issuer considers equivalent to it.
    pub subject_domain_policy: Oid<'a>,
}

/// `PolicyMappings ::= SEQUENCE SIZE (1..MAX) OF SEQUENCE { .. }` (RFC 5280 Section 4.2.1.5).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct PolicyMappings<'a>(pub SequenceOf<'a, PolicyMapping<'a>>);

impl<'a> PolicyMappings<'a> {
    /// The mappings, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, PolicyMapping<'a>> {
        self.0.iter()
    }

    /// The mappings of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(mappings: &'a [PolicyMapping<'a>]) -> Self {
        PolicyMappings(SequenceOf::from_slice(mappings))
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    /// "Conforming CAs SHOULD mark this extension as critical."
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `scratch` is too small or there are no mappings.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PkixError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_POLICY_MAPPINGS, critical, der))
    }
}

/// `PolicyConstraints ::= SEQUENCE { requireExplicitPolicy [0] SkipCerts OPTIONAL,
/// inhibitPolicyMapping [1] SkipCerts OPTIONAL }` (RFC 5280 Section 4.2.1.11).
///
/// "Conforming CAs MUST NOT issue certificates where policy constraints is an empty
/// sequence": a value with neither field is refused on decode and encode.
#[derive(Asn1, Clone, Copy, Debug, PartialEq, Eq)]
#[asn1(validate = constrains_something)]
pub struct PolicyConstraints {
    /// The number of further certificates after which an explicit policy is required.
    #[asn1(implicit = 0)]
    pub require_explicit_policy: Option<u32>,
    /// The number of further certificates after which policy mapping is no longer allowed.
    #[asn1(implicit = 1)]
    pub inhibit_policy_mapping: Option<u32>,
}

fn constrains_something(value: &PolicyConstraints) -> bool {
    value.require_explicit_policy.is_some() || value.inhibit_policy_mapping.is_some()
}

impl PolicyConstraints {
    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    /// "Conforming CAs MUST mark this extension as critical."
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `scratch` is too small or the value is empty.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PkixError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_POLICY_CONSTRAINTS, critical, der))
    }
}
