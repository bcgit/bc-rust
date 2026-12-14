//! `Attribute`, as RFC 5280's module gives it.

use crate::asn1::{Any, Asn1, OID, SequenceOf, SequenceOfIter, SetOf, SetOfIter};

/// `Attribute ::= SEQUENCE { type AttributeType, values SET OF AttributeValue }`, "at least
/// one value is required" (RFC 5280 Appendix A.1), each value as encoded. It is the
/// attribute of a PKCS #10 request as well, whose `values` are `SET SIZE(1..MAX)` (RFC 2986
/// Section 4.1). An empty set of values is refused on decode and encode.
#[derive(Asn1, Clone, Debug)]
pub struct Attribute<'a> {
    /// The attribute's type.
    pub r#type: OID<'a>,
    /// Its values, each as encoded.
    #[asn1(constraint = "SIZE (1..MAX)")]
    pub values: SetOf<'a, Any<'a>>,
}

impl<'a> Attribute<'a> {
    /// The values, in their encoded order.
    pub fn values(&self) -> SetOfIter<'a, Any<'a>> {
        self.values.iter()
    }
}

/// `SubjectDirectoryAttributes ::= SEQUENCE SIZE (1..MAX) OF Attribute` (RFC 5280 Section
/// 4.2.1.8), the value of the subjectDirectoryAttributes extension, which "Conforming CAs
/// MUST mark .. as non-critical".
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct SubjectDirectoryAttributes<'a>(pub SequenceOf<'a, Attribute<'a>>);

impl<'a> SubjectDirectoryAttributes<'a> {
    /// The attributes, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, Attribute<'a>> {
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

    /// The attributes of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(attributes: &'a [Attribute<'a>]) -> Self {
        SubjectDirectoryAttributes(SequenceOf::from_slice(attributes))
    }
}
