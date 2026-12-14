//! The CRL distribution points certificate extension (RFC 5280 Section 4.2.1.13) and the
//! issuing distribution point CRL extension (Section 5.2.5), with the `ReasonFlags` they are
//! made of.

use crate::PKIXError;
use crate::asn1::{Asn1, NamedBits, SequenceOf, SequenceOfIter, encode_to_slice};
use crate::x509::extensions::{Extension, mask_of, named_bits_of};
use crate::x509::general_name::{GeneralName, GeneralNames};
use crate::x509::name::RelativeDistinguishedName;
use crate::x509::oid::{ID_CE_CRL_DISTRIBUTION_POINTS, ID_CE_ISSUING_DISTRIBUTION_POINT};

/// `ReasonFlags ::= BIT STRING { unused(0), keyCompromise(1), cACompromise(2),
/// affiliationChanged(3), superseded(4), cessationOfOperation(5), certificateHold(6),
/// privilegeWithdrawn(7), aACompromise(8) }` (RFC 5280 Section 4.2.1.13).
///
/// A named bit list, as [`KeyUsage`](crate::x509::KeyUsage) is: each constant is its bit as
/// encoded, the first content octet in the low byte and the second in the high.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(transparent)]
pub struct ReasonFlags<'a>(pub NamedBits<'a>);

#[allow(non_upper_case_globals)]
impl<'a> ReasonFlags<'a> {
    /// `unused (0)`.
    pub const unused: u16 = 1 << 7;
    /// `keyCompromise (1)`.
    pub const keyCompromise: u16 = 1 << 6;
    /// `cACompromise (2)`.
    pub const cACompromise: u16 = 1 << 5;
    /// `affiliationChanged (3)`.
    pub const affiliationChanged: u16 = 1 << 4;
    /// `superseded (4)`.
    pub const superseded: u16 = 1 << 3;
    /// `cessationOfOperation (5)`.
    pub const cessationOfOperation: u16 = 1 << 2;
    /// `certificateHold (6)`.
    pub const certificateHold: u16 = 1 << 1;
    /// `privilegeWithdrawn (7)`.
    pub const privilegeWithdrawn: u16 = 1 << 0;
    /// `aACompromise (8)`.
    pub const aACompromise: u16 = 1 << 15;

    /// Every named bit.
    pub const ALL: u16 = 0x80FF;

    /// Whether every bit of `mask`, one of the constants or several joined with `|`, is
    /// asserted.
    pub fn has(&self, mask: u16) -> bool {
        self.bits() & mask == mask
    }

    /// The asserted bits, as the constants joined with `|`.
    pub fn bits(&self) -> u16 {
        mask_of(&self.0)
    }

    /// Reason flags from the constants joined with `|`, in DER's shortest form, borrowed
    /// from `scratch`.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] if a bit outside [`ALL`](Self::ALL) is set.
    pub fn from_bits(bits: u16, scratch: &'a mut [u8; 2]) -> Result<ReasonFlags<'a>, PKIXError> {
        if bits & !Self::ALL != 0 {
            return Err(PKIXError::InvalidForCreation("ReasonFlags has nine named bits"));
        }
        Ok(ReasonFlags(named_bits_of(bits, scratch)?))
    }
}

/// `DistributionPointName ::= CHOICE { fullName [0] GeneralNames, nameRelativeToCRLIssuer [1]
/// RelativeDistinguishedName }` (RFC 5280 Section 4.2.1.13).
#[derive(Asn1, Clone, Debug)]
pub enum DistributionPointName<'a> {
    /// Names for the same CRL, each "a different mechanism to obtain" it.
    #[asn1(implicit = 0)]
    FullName(GeneralNames<'a>),
    /// A fragment appended to the CRL issuer's name; "Conforming CAs SHOULD NOT use" it.
    #[asn1(implicit = 1)]
    NameRelativeToCRLIssuer(RelativeDistinguishedName<'a>),
}

/// `DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName OPTIONAL,
/// reasons [1] ReasonFlags OPTIONAL, cRLIssuer [2] GeneralNames OPTIONAL }` (RFC 5280 Section
/// 4.2.1.13). "A DistributionPoint MUST NOT consist of only the reasons field; either
/// distributionPoint or cRLIssuer MUST be present", and one that is neither is refused on
/// decode and encode.
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = names_the_crl)]
pub struct DistributionPoint<'a> {
    /// Where the CRL is; the tag is explicit, the type being a CHOICE.
    #[asn1(explicit = 0)]
    pub distribution_point: Option<DistributionPointName<'a>>,
    /// The reasons the CRL covers; all of them when absent.
    #[asn1(implicit = 1)]
    pub reasons: Option<ReasonFlags<'a>>,
    /// The CRL's issuer, when it is not the certificate's.
    #[asn1(implicit = 2)]
    pub crl_issuer: Option<GeneralNames<'a>>,
}

fn names_the_crl(point: &DistributionPoint<'_>) -> bool {
    point.distribution_point.is_some() || point.crl_issuer.is_some()
}

impl<'a> DistributionPoint<'a> {
    /// A distribution point of full names alone: the CRL for every reason, issued by the
    /// certificate's issuer.
    pub const fn from_full_name(names: GeneralNames<'a>) -> Self {
        DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(names)),
            reasons: None,
            crl_issuer: None,
        }
    }

    /// The names of a `fullName`, in order; none for the other forms.
    pub fn full_names(&self) -> impl Iterator<Item = Result<GeneralName<'a>, PKIXError>> + '_ {
        let names = match &self.distribution_point {
            Some(DistributionPointName::FullName(names)) => Some(names.iter()),
            _ => None,
        };
        names.into_iter().flatten().map(|name| name.map_err(PKIXError::from))
    }
}

/// `CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint` (RFC 5280 Section
/// 4.2.1.13), the value of the cRLDistributionPoints certificate extension.
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
#[allow(clippy::upper_case_acronyms)]
pub struct CRLDistributionPoints<'a>(pub SequenceOf<'a, DistributionPoint<'a>>);

impl<'a> CRLDistributionPoints<'a> {
    /// The distribution points, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, DistributionPoint<'a>> {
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

    /// The distribution points of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(points: &'a [DistributionPoint<'a>]) -> Self {
        CRLDistributionPoints(SequenceOf::from_slice(points))
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it. "The
    /// extension SHOULD be non-critical".
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or the value breaks a rule above.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_CRL_DISTRIBUTION_POINTS, critical, der))
    }
}

/// `IssuingDistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName
/// OPTIONAL, onlyContainsUserCerts [1] BOOLEAN DEFAULT FALSE, onlyContainsCACerts [2] BOOLEAN
/// DEFAULT FALSE, onlySomeReasons [3] ReasonFlags OPTIONAL, indirectCRL [4] BOOLEAN DEFAULT
/// FALSE, onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }` (RFC 5280 Section 5.2.5),
/// the value of the issuingDistributionPoint CRL extension.
///
/// Refused on decode and encode: more than one of the three `onlyContains` fields ("at
/// most one .. may be set to TRUE"), and the empty sequence, which "Conforming CRLs issuers
/// MUST NOT issue".
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = scope_is_stated_once)]
pub struct IssuingDistributionPoint<'a> {
    /// The distribution point this CRL is; the tag is explicit, the type being a CHOICE.
    #[asn1(explicit = 0)]
    pub distribution_point: Option<DistributionPointName<'a>>,
    /// The CRL covers end entity certificates only.
    #[asn1(implicit = 1, default = false)]
    pub only_contains_user_certs: bool,
    /// The CRL covers CA certificates only.
    #[asn1(implicit = 2, default = false)]
    pub only_contains_ca_certs: bool,
    /// The reasons the CRL covers; all of them when absent.
    #[asn1(implicit = 3)]
    pub only_some_reasons: Option<ReasonFlags<'a>>,
    /// The CRL lists certificates of issuers other than its own.
    #[asn1(implicit = 4, default = false)]
    pub indirect_crl: bool,
    /// The CRL covers attribute certificates only; a conforming issuer leaves it `false`.
    #[asn1(implicit = 5, default = false)]
    pub only_contains_attribute_certs: bool,
}

fn scope_is_stated_once(point: &IssuingDistributionPoint<'_>) -> bool {
    let only = [
        point.only_contains_user_certs,
        point.only_contains_ca_certs,
        point.only_contains_attribute_certs,
    ];
    let stated = only.iter().filter(|only| **only).count();
    let empty = stated == 0
        && !point.indirect_crl
        && point.distribution_point.is_none()
        && point.only_some_reasons.is_none();
    stated <= 1 && !empty
}

impl<'a> IssuingDistributionPoint<'a> {
    /// An issuing distribution point of `distribution_point` alone, every flag `false` and
    /// every reason covered; the other fields are public.
    pub const fn new(distribution_point: DistributionPointName<'a>) -> Self {
        IssuingDistributionPoint {
            distribution_point: Some(distribution_point),
            only_contains_user_certs: false,
            only_contains_ca_certs: false,
            only_some_reasons: None,
            indirect_crl: false,
            only_contains_attribute_certs: false,
        }
    }

    /// The value as an extension, its DER encoded into `scratch` and borrowed from it. It
    /// "is a critical CRL extension".
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or the value breaks a rule above.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_ISSUING_DISTRIBUTION_POINT, critical, der))
    }
}
