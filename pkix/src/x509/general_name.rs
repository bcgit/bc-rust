//! `GeneralName` and `GeneralNames` (RFC 5280 Section 4.2.1.6), the name forms the
//! alternative name, name constraints, information access, key identifier and distribution
//! point extensions are made of.

use crate::asn1::{
    Any, Asn1, BMPString, IA5String, OID, OctetString, PrintableString, SequenceOf, SequenceOfIter,
    TeletexString, UTF8String, UniversalString,
};
use crate::x509::name::Name;

/// `GeneralName` (RFC 5280 Section 4.2.1.6). `x400Address [3] ORAddress` is kept as encoded,
/// in [`Unknown`](Self::Unknown) with its tag.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(extensible)]
pub enum GeneralName<'a> {
    /// `otherName [0] AnotherName`.
    #[asn1(implicit = 0)]
    OtherName(AnotherName<'a>),
    /// `rfc822Name [1] IA5String`.
    #[asn1(implicit = 1)]
    RFC822Name(IA5String<'a>),
    /// `dNSName [2] IA5String`.
    #[asn1(implicit = 2)]
    DNSName(IA5String<'a>),
    /// `directoryName [4] Name`.
    #[asn1(explicit = 4)]
    DirectoryName(Name<'a>),
    /// `ediPartyName [5] EDIPartyName`.
    #[asn1(implicit = 5)]
    EDIPartyName(EDIPartyName<'a>),
    /// `uniformResourceIdentifier [6] IA5String`.
    #[asn1(implicit = 6)]
    UniformResourceIdentifier(IA5String<'a>),
    /// `iPAddress [7] OCTET STRING`: four octets for IPv4, sixteen for IPv6, and in a name
    /// constraint the address followed by a mask of the same length (Section 4.2.1.10).
    #[asn1(implicit = 7)]
    IPAddress(OctetString<'a>),
    /// `registeredID [8] OBJECT IDENTIFIER`.
    #[asn1(implicit = 8)]
    RegisteredID(OID<'a>),
    /// Any other alternative, with its tag.
    Unknown(Any<'a>),
}

/// `AnotherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY DEFINED BY
/// type-id }` (RFC 5280 Section 4.2.1.6).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct AnotherName<'a> {
    /// What kind of name `value` is.
    pub type_id: OID<'a>,
    /// The name, as encoded.
    #[asn1(explicit = 0)]
    pub value: Any<'a>,
}

/// `EDIPartyName ::= SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL, partyName [1]
/// DirectoryString }` (RFC 5280 Section 4.2.1.6). Both tags are explicit, the type being a
/// CHOICE.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EDIPartyName<'a> {
    /// Who assigned the party's name.
    #[asn1(explicit = 0)]
    pub name_assigner: Option<DirectoryString<'a>>,
    /// The party's name.
    #[asn1(explicit = 1)]
    pub party_name: DirectoryString<'a>,
}

/// `DirectoryString` (RFC 5280 Section 4.1.2.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub enum DirectoryString<'a> {
    /// `teletexString TeletexString`.
    TeletexString(TeletexString<'a>),
    /// `printableString PrintableString`.
    PrintableString(PrintableString<'a>),
    /// `universalString UniversalString`.
    UniversalString(UniversalString<'a>),
    /// `utf8String UTF8String`.
    UTF8String(UTF8String<'a>),
    /// `bmpString BMPString`.
    BMPString(BMPString<'a>),
}

/// `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName` (RFC 5280 Section 4.2.1.6): the
/// value of the subjectAltName and issuerAltName extensions, and of the certificateIssuer
/// CRL entry extension.
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct GeneralNames<'a>(pub SequenceOf<'a, GeneralName<'a>>);

impl<'a> GeneralNames<'a> {
    /// The names, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, GeneralName<'a>> {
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

    /// The names of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(names: &'a [GeneralName<'a>]) -> Self {
        GeneralNames(SequenceOf::from_slice(names))
    }
}
