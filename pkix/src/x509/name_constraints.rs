//! The name constraints extension (RFC 5280 Section 4.2.1.10).

use crate::PKIXError;
use crate::asn1::{Asn1, SequenceOf, SequenceOfIter, encode_to_slice};
use crate::x509::extensions::Extension;
use crate::x509::general_name::GeneralName;
use crate::x509::oid::ID_CE_NAME_CONSTRAINTS;

/// `NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees OPTIONAL,
/// excludedSubtrees [1] GeneralSubtrees OPTIONAL }` (RFC 5280 Section 4.2.1.10).
///
/// "Conforming CAs MUST NOT issue certificates where name constraints is an empty
/// sequence": a value with neither field is refused on decode and encode.
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = constrains_something)]
pub struct NameConstraints<'a> {
    /// The name spaces later names must fall within, for each name form present.
    #[asn1(implicit = 0)]
    pub permitted_subtrees: Option<GeneralSubtrees<'a>>,
    /// The name spaces later names must not fall within; these win over a permission.
    #[asn1(implicit = 1)]
    pub excluded_subtrees: Option<GeneralSubtrees<'a>>,
}

fn constrains_something(value: &NameConstraints<'_>) -> bool {
    value.permitted_subtrees.is_some() || value.excluded_subtrees.is_some()
}

impl<'a> NameConstraints<'a> {
    /// The value as an extension, its DER encoded into `scratch` and borrowed from it.
    /// "Conforming CAs MUST mark this extension as critical."
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small or the value breaks a rule above.
    pub fn to_extension<'s>(
        &self,
        critical: bool,
        scratch: &'s mut [u8],
    ) -> Result<Extension<'s>, PKIXError> {
        let der = encode_to_slice(self, scratch)?;
        Ok(Extension::new(ID_CE_NAME_CONSTRAINTS, critical, der))
    }
}

/// `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree` (RFC 5280 Section
/// 4.2.1.10).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct GeneralSubtrees<'a>(pub SequenceOf<'a, GeneralSubtree<'a>>);

impl<'a> GeneralSubtrees<'a> {
    /// The subtrees, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, GeneralSubtree<'a>> {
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

    /// The subtrees of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(subtrees: &'a [GeneralSubtree<'a>]) -> Self {
        GeneralSubtrees(SequenceOf::from_slice(subtrees))
    }
}

/// `GeneralSubtree ::= SEQUENCE { base GeneralName, minimum [0] BaseDistance DEFAULT 0,
/// maximum [1] BaseDistance OPTIONAL }` (RFC 5280 Section 4.2.1.10).
///
/// "Within this profile, the minimum and maximum fields are not used with any name forms,
/// thus, the minimum MUST be zero, and maximum MUST be absent"; other values decode, for the
/// application that meets them to act on.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct GeneralSubtree<'a> {
    /// The name space, in the form its kind of name is constrained by.
    pub base: GeneralName<'a>,
    /// Zero in this profile.
    #[asn1(implicit = 0, default = 0)]
    pub minimum: u32,
    /// Absent in this profile.
    #[asn1(implicit = 1)]
    pub maximum: Option<u32>,
}

impl<'a> GeneralSubtree<'a> {
    /// The subtree at `base`, as this profile writes one.
    pub const fn new(base: GeneralName<'a>) -> Self {
        GeneralSubtree { base, minimum: 0, maximum: None }
    }
}
