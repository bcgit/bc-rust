//! Distinguished names, RFC 5280 Section 4.1.2.4.

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Asn1, BmpString, Config, Encode, Ia5String, Oid, PrintableString, SequenceOf,
    SequenceOfIter, SetOf, SetOfIter, SliceReader, Tag, TeletexString, UniversalString, Utf8String,
    Writer, header_len, sort_der_set_of,
};
use crate::scratch::Scratch;

use crate::PkixError;
use crate::x509::oid::{
    ID_AT_COMMON_NAME, ID_AT_COUNTRY_NAME, ID_AT_LOCALITY_NAME, ID_AT_ORGANIZATION_NAME,
    ID_AT_ORGANIZATIONAL_UNIT_NAME, ID_AT_SERIAL_NUMBER, ID_AT_STATE_OR_PROVINCE_NAME,
    ID_DOMAIN_COMPONENT, ID_EMAIL_ADDRESS,
};

/// `Name ::= CHOICE { rdnSequence RDNSequence }` with `RDNSequence ::= SEQUENCE OF
/// RelativeDistinguishedName` (RFC 5280 Section 4.1.2.4): a distinguished name, as decoded.
///
/// Built a component at a time with [`NameBuilder`], or from attributes with
/// [`from_rdns`](Self::from_rdns).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent)]
pub struct Name<'a>(pub SequenceOf<'a, RelativeDistinguishedName<'a>>);

impl<'a> Name<'a> {
    /// The relative distinguished names, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, RelativeDistinguishedName<'a>> {
        self.0.iter()
    }

    /// The number of relative distinguished names.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none, the empty subject of Section 4.1.2.6.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A name from its relative distinguished names, each a slice of attributes in DER order
    /// ([`sort_attributes`]), encoded into `scratch` and borrowed from it.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `scratch` is too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)), an
    /// RDN is empty or its attributes are not in DER order
    /// ([`ErrorKind::SetOfNotSorted`](bouncycastle_pkix::asn1::ErrorKind::SetOfNotSorted)).
    pub fn from_rdns<'s>(
        rdns: &[&[AttributeTypeAndValue<'_>]],
        scratch: &'s mut [u8],
    ) -> Result<Name<'s>, PkixError> {
        let mut content_len = 0u64;
        for rdn in rdns {
            let rdn_len = SetOf::from_slice(rdn).encoded_len()?;
            content_len = content_len.saturating_add(u64::try_from(rdn_len).unwrap_or(u64::MAX));
        }
        let written = {
            let mut writer = Writer::new(&mut *scratch);
            writer
                .write_header(Identifier { tag: Tag::SEQUENCE, constructed: true }, content_len)?;
            for rdn in rdns {
                writer.write(&SetOf::from_slice(rdn))?;
            }
            writer.position()
        };
        let encoded: &'s [u8] = &*scratch;
        let mut reader = SliceReader::new(encoded.get(..written).unwrap_or(&[]), &Config::DER);
        let name = reader.read::<Name<'s>>()?;
        reader.finish()?;
        Ok(name)
    }
}

/// Builds a [`Name`] a relative distinguished name at a time, in the order they are to
/// appear, into a buffer the name then borrows:
///
/// ```
/// use bouncycastle_pkix::x509::NameBuilder;
///
/// let mut scratch = [0u8; 128];
/// let name = NameBuilder::new(&mut scratch)
///     .with_country("AU")
///     .with_organization("Example Org")
///     .with_organizational_unit("Research")
///     .with_common_name("Example CA")
///     .finish()?;
/// assert_eq!(name.len(), 4);
/// # Ok::<(), bouncycastle_pkix::PkixError>(())
/// ```
///
/// The first step that fails is reported by [`finish`](Self::finish), and the steps after
/// it do nothing. A `countryName` is two characters, by whichever step it is given. The named steps write the type RFC 5280 Appendix A.1 gives the attribute:
/// a `UTF8String` for a `DirectoryString`, a `PrintableString` for the country and the
/// serial number, an `IA5String` for a domain component and an e-mail address.
#[derive(Debug)]
pub struct NameBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the RDNs from its start.
    len: usize,
    error: Option<PkixError>,
}

impl<'s> NameBuilder<'s> {
    /// A name with no components yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        NameBuilder { scratch: Scratch::Fixed(scratch), len: 0, error: None }
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the components need: an empty one
    /// will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        NameBuilder { scratch: Scratch::Growing(scratch), len: 0, error: None }
    }

    /// With one relative distinguished name of several attributes, a multi-valued RDN, in
    /// DER order ([`sort_attributes`]).
    pub fn with_rdns(mut self, attributes: &[AttributeTypeAndValue<'_>]) -> Self {
        if self.error.is_some() {
            return self;
        }
        if attributes.is_empty() {
            self.error = Some(PkixError::InvalidForCreation(
                "a relative distinguished name has an attribute",
            ));
            return self;
        }
        // X520countryName ::= PrintableString (SIZE (2))
        let short_or_long = |attribute: &AttributeTypeAndValue<'_>| {
            attribute.r#type == ID_AT_COUNTRY_NAME
                && attribute.value.as_str().is_some_and(|country| country.len() != 2)
        };
        if attributes.iter().any(short_or_long) {
            self.error = Some(PkixError::InvalidForCreation("countryName is two characters"));
            return self;
        }
        let rdn = SetOf::from_slice(attributes);
        if let Ok(rdn_len) = rdn.encoded_len() {
            self.scratch.reserve(self.len, rdn_len);
        }
        let mut writer = Writer::new(self.scratch.get_mut(self.len..).unwrap_or(&mut []));
        match writer.write(&rdn) {
            Ok(()) => self.len += writer.position(),
            Err(e) => self.error = Some(e.into()),
        }
        self
    }

    /// With a relative distinguished name of one attribute.
    pub fn with_rdn(self, attribute: AttributeTypeAndValue<'_>) -> Self {
        self.with_rdns(&[attribute])
    }

    /// With a relative distinguished name of one attribute, from its type and its value:
    /// an [`AttributeValue`] or one of the string types it has an alternative for.
    pub fn with_atv<'v>(self, r#type: Oid<'v>, value: impl Into<AttributeValue<'v>>) -> Self {
        self.with_rdn(AttributeTypeAndValue::new(r#type, value))
    }

    /// With a `countryName`: the two letters of an ISO 3166 code.
    pub fn with_country(self, country: &str) -> Self {
        self.with_printable(ID_AT_COUNTRY_NAME, country)
    }

    /// With a `stateOrProvinceName`.
    pub fn with_state_or_province(self, name: &str) -> Self {
        self.with_utf8(ID_AT_STATE_OR_PROVINCE_NAME, name)
    }

    /// With a `localityName`.
    pub fn with_locality(self, name: &str) -> Self {
        self.with_utf8(ID_AT_LOCALITY_NAME, name)
    }

    /// With an `organizationName`.
    pub fn with_organization(self, name: &str) -> Self {
        self.with_utf8(ID_AT_ORGANIZATION_NAME, name)
    }

    /// With an `organizationalUnitName`.
    pub fn with_organizational_unit(self, name: &str) -> Self {
        self.with_utf8(ID_AT_ORGANIZATIONAL_UNIT_NAME, name)
    }

    /// With a `commonName`.
    pub fn with_common_name(self, name: &str) -> Self {
        self.with_utf8(ID_AT_COMMON_NAME, name)
    }

    /// With a `serialNumber`, of the characters of a `PrintableString`.
    pub fn with_serial_number(self, serial_number: &str) -> Self {
        self.with_printable(ID_AT_SERIAL_NUMBER, serial_number)
    }

    /// With a `domainComponent`, one label of a domain name, in ASCII.
    pub fn with_domain_component(self, label: &str) -> Self {
        self.with_ia5(ID_DOMAIN_COMPONENT, label)
    }

    /// With an `emailAddress`, in ASCII; "Conforming implementations generating new
    /// certificates with electronic mail addresses MUST use the rfc822Name in the subject
    /// alternative name extension" (RFC 5280 Section 4.1.2.6), so this is for names that
    /// must match an existing one.
    pub fn with_email_address(self, address: &str) -> Self {
        self.with_ia5(ID_EMAIL_ADDRESS, address)
    }

    /// The name, borrowed from the buffer.
    ///
    /// # Errors
    /// The first failure of a step: [`PkixError::Asn1`] if the buffer is too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)), a
    /// string has a character its type does not, or the attributes of
    /// [`with_rdns`](Self::with_rdns) are not in DER order, and
    /// [`PkixError::InvalidForCreation`] if a country is not two characters or
    /// [`with_rdns`](Self::with_rdns) was given no attributes. The buffer
    /// must also hold the name's own header, of up to four octets for a name under 64 KiB.
    pub fn finish(self) -> Result<Name<'s>, PkixError> {
        let NameBuilder { mut scratch, len, error } = self;
        if let Some(error) = error {
            return Err(error);
        }
        // The RDNs were written from the start: move them up to make room for the header.
        let header = header_len(Tag::SEQUENCE, true, len);
        scratch.reserve(len, header);
        let scratch = scratch.into_slice();
        let total = header.saturating_add(len);
        if total > scratch.len() {
            let kind = crate::asn1::ErrorKind::InsufficientSize { required: total };
            return Err(crate::asn1::Error::new(kind, 0).into());
        }
        scratch.copy_within(..len, header);
        Writer::new(&mut *scratch).write_header(
            Identifier { tag: Tag::SEQUENCE, constructed: true },
            u64::try_from(len).unwrap_or(u64::MAX),
        )?;
        let encoded: &'s [u8] = &*scratch;
        let mut reader = SliceReader::new(encoded.get(..total).unwrap_or(&[]), &Config::DER);
        let name = reader.read::<Name<'s>>()?;
        reader.finish()?;
        Ok(name)
    }

    fn with_utf8(self, r#type: Oid<'_>, text: &str) -> Self {
        self.with_atv(r#type, Utf8String::new(text))
    }

    fn with_printable(mut self, r#type: Oid<'_>, text: &str) -> Self {
        match PrintableString::new(text) {
            Ok(text) => self.with_atv(r#type, text),
            Err(e) => {
                self.error.get_or_insert(invalid_value(e));
                self
            }
        }
    }

    fn with_ia5(mut self, r#type: Oid<'_>, text: &str) -> Self {
        match Ia5String::new(text) {
            Ok(text) => self.with_atv(r#type, text),
            Err(e) => {
                self.error.get_or_insert(invalid_value(e));
                self
            }
        }
    }
}

fn invalid_value(e: crate::asn1::ValueError) -> PkixError {
    crate::asn1::Error::new(crate::asn1::ErrorKind::InvalidValue(e), 0).into()
}

impl PartialEq for Name<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .zip(other.iter())
                .all(|(a, b)| matches!((a, b), (Ok(a), Ok(b)) if a == b))
    }
}

impl Eq for Name<'_> {}

/// `RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue` (RFC 5280
/// Section 4.1.2.4).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct RelativeDistinguishedName<'a>(pub SetOf<'a, AttributeTypeAndValue<'a>>);

impl<'a> RelativeDistinguishedName<'a> {
    /// The attributes, in their encoded order.
    pub fn iter(&self) -> SetOfIter<'a, AttributeTypeAndValue<'a>> {
        self.0.iter()
    }

    /// The number of attributes, at least one.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Never true for a decoded value; here for the collection shape.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl PartialEq for RelativeDistinguishedName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .zip(other.iter())
                .all(|(a, b)| matches!((a, b), (Ok(a), Ok(b)) if a == b))
    }
}

impl Eq for RelativeDistinguishedName<'_> {}

/// Sorts the attributes of one relative distinguished name into DER order, for
/// [`Name::from_rdns`]. `scratch` must hold the two largest attribute encodings at once.
///
/// # Errors
/// [`PkixError::Asn1`] if `scratch` is too small, with nothing sorted, or an attribute cannot
/// be encoded.
pub fn sort_attributes(
    attributes: &mut [AttributeTypeAndValue<'_>],
    scratch: &mut [u8],
) -> Result<(), PkixError> {
    sort_der_set_of(attributes, scratch)?;
    Ok(())
}

/// `AttributeTypeAndValue ::= SEQUENCE { type AttributeType, value AttributeValue }` (RFC 5280
/// Section 4.1.2.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct AttributeTypeAndValue<'a> {
    /// `AttributeType ::= OBJECT IDENTIFIER`; the standard ones are in [`crate::x509::oid`].
    pub r#type: Oid<'a>,
    /// `AttributeValue ::= ANY DEFINED BY AttributeType`.
    pub value: AttributeValue<'a>,
}

/// An attribute's value: the five alternatives of `DirectoryString` (RFC 5280 Section
/// 4.1.2.4), the IA5String of `domainComponent` and `emailAddress`, and any other type as
/// decoded.
///
/// A conforming CA uses `PrintableString` or `UTF8String` for a `DirectoryString` (Section
/// 4.1.2.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(extensible)]
pub enum AttributeValue<'a> {
    /// `teletexString TeletexString`.
    TeletexString(TeletexString<'a>),
    /// `printableString PrintableString`.
    PrintableString(PrintableString<'a>),
    /// `universalString UniversalString`.
    UniversalString(UniversalString<'a>),
    /// `utf8String UTF8String`.
    Utf8String(Utf8String<'a>),
    /// `bmpString BMPString`.
    BmpString(BmpString<'a>),
    /// An IA5String, the type of `domainComponent` and `emailAddress`.
    Ia5String(Ia5String<'a>),
    /// A value of another type.
    Unknown(Any<'a>),
}

impl<'a> AttributeTypeAndValue<'a> {
    /// The attribute of a type and its value: an [`AttributeValue`] or one of the string
    /// types it has an alternative for.
    pub fn new(r#type: Oid<'a>, value: impl Into<AttributeValue<'a>>) -> Self {
        AttributeTypeAndValue { r#type, value: value.into() }
    }
}

impl<'a> From<TeletexString<'a>> for AttributeValue<'a> {
    fn from(value: TeletexString<'a>) -> Self {
        AttributeValue::TeletexString(value)
    }
}

impl<'a> From<PrintableString<'a>> for AttributeValue<'a> {
    fn from(value: PrintableString<'a>) -> Self {
        AttributeValue::PrintableString(value)
    }
}

impl<'a> From<UniversalString<'a>> for AttributeValue<'a> {
    fn from(value: UniversalString<'a>) -> Self {
        AttributeValue::UniversalString(value)
    }
}

impl<'a> From<Utf8String<'a>> for AttributeValue<'a> {
    fn from(value: Utf8String<'a>) -> Self {
        AttributeValue::Utf8String(value)
    }
}

impl<'a> From<BmpString<'a>> for AttributeValue<'a> {
    fn from(value: BmpString<'a>) -> Self {
        AttributeValue::BmpString(value)
    }
}

impl<'a> From<Ia5String<'a>> for AttributeValue<'a> {
    fn from(value: Ia5String<'a>) -> Self {
        AttributeValue::Ia5String(value)
    }
}

impl<'a> AttributeValue<'a> {
    /// The text of a `PrintableString`, `UTF8String` or IA5String value; `None` for the
    /// others, whose characters are not `str`.
    pub fn as_str(&self) -> Option<&'a str> {
        match self {
            AttributeValue::PrintableString(s) => Some(s.as_str()),
            AttributeValue::Utf8String(s) => Some(s.as_str()),
            AttributeValue::Ia5String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Whether the value is one of `DirectoryString`'s five alternatives.
    pub fn is_directory_string(&self) -> bool {
        !matches!(self, AttributeValue::Ia5String(_) | AttributeValue::Unknown(_))
    }
}
