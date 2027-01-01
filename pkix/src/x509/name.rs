//! Distinguished names, RFC 5280 Section 4.1.2.4.

use core::fmt::{self, Write};

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Any, Asn1, BMPString, Config, Encode, IA5String, OID, PrintableString, SequenceOf,
    SequenceOfIter, SetOf, SetOfIter, SliceReader, Tag, TeletexString, UTF8String, UniversalString,
    Writer, header_len, oid, sort_der_set_of,
};
use crate::scratch::Scratch;

use crate::PKIXError;
use crate::x509::name_match::{has_characters, names_match};
use crate::x509::oid::{
    ID_AT_COMMON_NAME, ID_AT_COUNTRY_NAME, ID_AT_DN_QUALIFIER, ID_AT_GENERATION_QUALIFIER,
    ID_AT_GIVEN_NAME, ID_AT_INITIALS, ID_AT_LOCALITY_NAME, ID_AT_NAME, ID_AT_ORGANIZATION_NAME,
    ID_AT_ORGANIZATIONAL_UNIT_NAME, ID_AT_PSEUDONYM, ID_AT_SERIAL_NUMBER,
    ID_AT_STATE_OR_PROVINCE_NAME, ID_AT_SURNAME, ID_AT_TITLE, ID_DOMAIN_COMPONENT,
    ID_EMAIL_ADDRESS,
};

/// `Name ::= CHOICE { rdnSequence RDNSequence }` with `RDNSequence ::= SEQUENCE OF
/// RelativeDistinguishedName` (RFC 5280 Section 4.1.2.4): a distinguished name, as decoded.
///
/// Built a component at a time with [`NameBuilder`], or from attributes with
/// [`from_rdns`](Self::from_rdns). One of more than [`MAX_RDNS`] relative distinguished
/// names is refused on decode and encode as
/// [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated).
///
/// It prints as RFC 4514's string, the last relative distinguished name first:
///
/// ```
/// use bouncycastle_pkix::x509::NameBuilder;
///
/// let mut scratch = [0u8; 128];
/// let name = NameBuilder::new(&mut scratch)
///     .with_country("AU")
///     .with_organization("Example, Org")
///     .with_common_name("Example CA")
///     .finish()?;
/// assert_eq!(name.to_string(), r"CN=Example CA,O=Example\, Org,C=AU");
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, validate = rdns_within_bound)]
pub struct Name<'a>(pub SequenceOf<'a, RelativeDistinguishedName<'a>>);

/// The most relative distinguished names a [`Name`] is read or written with: with
/// [`MAX_RDN_ATTRIBUTES`], the bound on what comparing two names takes.
pub const MAX_RDNS: usize = 32;

/// Whether there are at most [`MAX_RDNS`] relative distinguished names and none has more
/// than [`MAX_RDN_ATTRIBUTES`]. One that does not read as a set is left to surface, with
/// its own error, when it is read.
fn rdns_within_bound(name: &Name<'_>) -> bool {
    if name.0.len() > MAX_RDNS {
        return false;
    }
    match name.0.encoded() {
        Some(mut rdns) => {
            while !rdns.is_empty() {
                match rdns.read::<SetOf<'_, Any<'_>>>() {
                    Ok(rdn) if rdn.len() > MAX_RDN_ATTRIBUTES => return false,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            true
        }
        // Built from items, each of which is held to its bound as it is written.
        None => true,
    }
}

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
    /// ([`sort_attributes`]), encoded into `scratch` and borrowed from it. The lengths of the
    /// values are not checked, as [`NameBuilder`] checks them.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `scratch` is too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)), an
    /// RDN is empty or its attributes are not in DER order
    /// ([`ErrorKind::SetOfNotSorted`](bouncycastle_pkix::asn1::ErrorKind::SetOfNotSorted)),
    /// or there are more than [`MAX_RDNS`] or one has more than [`MAX_RDN_ATTRIBUTES`]
    /// ([`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated)).
    pub fn from_rdns<'s>(
        rdns: &[&[AttributeTypeAndValue<'_>]],
        scratch: &'s mut [u8],
    ) -> Result<Name<'s>, PKIXError> {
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

    /// The name as its RFC 4514 string, which is what it prints as.
    #[cfg(feature = "alloc")]
    pub fn to_rfc4514_string(&self) -> alloc::string::String {
        alloc::string::ToString::to_string(self)
    }
}

/// What [`Name`] prints in place of what does not decode. A string of RFC 4514 has no `<`
/// that is not escaped, so it is not part of a name.
const UNDECODABLE: &str = "<undecodable>";

/// `streetAddress (2.5.4.9)`, RFC 4514 Section 3.
const ID_AT_STREET_ADDRESS: OID<'static> = oid!("2.5.4.9");
/// `userId (0.9.2342.19200300.100.1.1)`, RFC 4514 Section 3.
const ID_USER_ID: OID<'static> = oid!("0.9.2342.19200300.100.1.1");

/// The string of RFC 4514 Section 2, UTF-8 with no character escaped that need not be but
/// the control characters, the line and paragraph separators and the characters that set
/// the direction of text, each octet of which is a backslash and two hexadecimal digits:
/// `CN=Example CA,O=Example\, Org,C=AU`.
///
/// An attribute has its short name where Section 3 lists one (`CN`, `L`, `ST`, `O`, `OU`,
/// `C`, `STREET`, `DC`, `UID`) and, as Section 2.3 has a registered short name used for a
/// type that has one, for `serialNumber`, `dnQualifier`, `title`, `sn`, `givenName`,
/// `initials`, `generationQualifier`, `pseudonym` and `emailAddress`. Any other is its
/// dotted type and `#` with its value's encoding in hexadecimal, as is a value that is a
/// `TeletexString` or not a string. A relative distinguished name or an attribute that
/// does not decode prints as `<undecodable>`, which also stands for those after it. A
/// relative distinguished name with no attribute prints as `<undecodable>` alone.
impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Iteration ends at an RDN that does not decode, so one marker is that RDN and the
        // rest; they are the last, so the marker is written first.
        let mut decoded = 0usize;
        let mut failed = false;
        for rdn in self.iter() {
            match rdn {
                Ok(_) => decoded += 1,
                Err(_) => failed = true,
            }
        }
        if failed {
            f.write_str(UNDECODABLE)?;
        }
        // RFC 4514 Section 2.1: "If the RDNSequence is an empty sequence, the result is the
        // empty or zero-length string."
        fmt_rdns_reversed(f, self.iter(), decoded, &mut { failed })
    }
}

/// Writes the first `count` RDNs of `rdns`, all of which decode, in the order of RFC 4514
/// Section 2.1: "starting with the last element of the sequence and moving backwards toward
/// the first", "separated by a comma (',' U+002C) character". `written` is whether anything
/// precedes them.
///
/// The encoding is read forwards only and nothing is allocated, so the later half is
/// written from a copy of the iterator moved up to it, then the earlier half: each level
/// reads its RDNs once, and there are log2(`count`) levels of both work and recursion.
fn fmt_rdns_reversed<'a>(
    f: &mut fmt::Formatter<'_>,
    mut rdns: SequenceOfIter<'a, RelativeDistinguishedName<'a>>,
    count: usize,
    written: &mut bool,
) -> fmt::Result {
    if count <= 1 {
        if let (1, Some(Ok(rdn))) = (count, rdns.next()) {
            if core::mem::replace(written, true) {
                f.write_str(",")?;
            }
            fmt_rdn(f, &rdn)?;
        }
        return Ok(());
    }
    let earlier = count / 2;
    let mut later = rdns.clone();
    for _ in 0..earlier {
        later.next();
    }
    fmt_rdns_reversed(f, later, count - earlier, written)?;
    fmt_rdns_reversed(f, rdns, earlier, written)
}

/// RFC 4514 Section 2.2: "the output consists of the string encodings of each
/// AttributeTypeAndValue (according to Section 2.3), in any order", here the encoded one,
/// and "the outputs from adjoining AttributeTypeAndValues are separated by a plus sign ('+'
/// U+002B) character".
fn fmt_rdn(f: &mut fmt::Formatter<'_>, rdn: &RelativeDistinguishedName<'_>) -> fmt::Result {
    let mut attributes = rdn.iter().peekable();
    // An RDN is "SET SIZE (1..MAX)", so one with nothing in it is not one.
    if attributes.peek().is_none() {
        return f.write_str(UNDECODABLE);
    }
    for (i, attribute) in attributes.enumerate() {
        if i > 0 {
            f.write_str("+")?;
        }
        match attribute {
            Ok(attribute) => fmt_attribute(f, &attribute)?,
            Err(_) => f.write_str(UNDECODABLE)?,
        }
    }
    Ok(())
}

/// The short names an implementation must recognize, the table of RFC 4514 Section 3, in
/// its capitals; then, for Section 2.3's "If the AttributeType is defined to have a short
/// name (descriptor) [RFC4512] and that short name is known to be registered [..] as
/// identifying the AttributeType, that short name, a <descr>, is used", the other
/// attribute types RFC 5280 Section 4.1.2.4 has an implementation receive, under the
/// descriptor RFC 4519 Section 2 gives each. `pseudonym` and `emailAddress` are not in RFC
/// 4519 and are as OpenSSL prints them.
fn short_name(r#type: &OID<'_>) -> Option<&'static str> {
    let names = [
        (ID_AT_COMMON_NAME, "CN"),
        (ID_AT_LOCALITY_NAME, "L"),
        (ID_AT_STATE_OR_PROVINCE_NAME, "ST"),
        (ID_AT_ORGANIZATION_NAME, "O"),
        (ID_AT_ORGANIZATIONAL_UNIT_NAME, "OU"),
        (ID_AT_COUNTRY_NAME, "C"),
        (ID_AT_STREET_ADDRESS, "STREET"),
        (ID_DOMAIN_COMPONENT, "DC"),
        (ID_USER_ID, "UID"),
        (ID_AT_SERIAL_NUMBER, "serialNumber"),
        (ID_AT_DN_QUALIFIER, "dnQualifier"),
        (ID_AT_TITLE, "title"),
        (ID_AT_SURNAME, "sn"),
        (ID_AT_GIVEN_NAME, "givenName"),
        (ID_AT_INITIALS, "initials"),
        (ID_AT_GENERATION_QUALIFIER, "generationQualifier"),
        (ID_AT_PSEUDONYM, "pseudonym"),
        (ID_EMAIL_ADDRESS, "emailAddress"),
    ];
    names.iter().find(|(id, _)| id == r#type).map(|(_, name)| *name)
}

/// RFC 4514 Section 2.3: "the string representation of the AttributeType, followed by an
/// equals sign ('=' U+003D) character, followed by the string representation of the
/// AttributeValue", the type as its short name or else "the dotted-decimal encoding".
fn fmt_attribute(f: &mut fmt::Formatter<'_>, attribute: &AttributeTypeAndValue<'_>) -> fmt::Result {
    let short = short_name(&attribute.r#type);
    match short {
        Some(name) => f.write_str(name)?,
        None => write!(f, "{}", attribute.r#type)?,
    }
    f.write_str("=")?;
    // Section 2.4: "If the AttributeType is of the dotted-decimal form, the AttributeValue
    // is represented by an number sign ('#' U+0023) character followed by the hexadecimal
    // encoding of each of the octets of the BER encoding of the X.500 AttributeValue. This
    // form is also used when the syntax of the AttributeValue does not have an
    // LDAP-specific [..] string encoding defined for it".
    if short.is_none() {
        return fmt_hex_value(f, &attribute.value);
    }
    // Otherwise "the value is converted first to a UTF-8-encoded Unicode string according
    // to its syntax specification". The two UCS types are read as their characters; a
    // TeletexString's octets have no reading here, and "this form may also be used in other
    // cases".
    let replaced = |c: Result<char, _>| c.unwrap_or(char::REPLACEMENT_CHARACTER);
    match &attribute.value {
        AttributeValue::PrintableString(s) => fmt_string_value(f, s.as_str().chars()),
        AttributeValue::UTF8String(s) => fmt_string_value(f, s.as_str().chars()),
        AttributeValue::IA5String(s) => fmt_string_value(f, s.as_str().chars()),
        AttributeValue::BMPString(s) => fmt_string_value(f, s.chars().map(replaced)),
        AttributeValue::UniversalString(s) => fmt_string_value(f, s.chars().map(replaced)),
        value @ (AttributeValue::TeletexString(_) | AttributeValue::Unknown(_)) => {
            fmt_hex_value(f, value)
        }
    }
}

/// `#` and the value's encoding in hexadecimal: as it was read for a value of another type,
/// and the DER of a string.
fn fmt_hex_value(f: &mut fmt::Formatter<'_>, value: &AttributeValue<'_>) -> fmt::Result {
    let (tag, contents) = match value {
        AttributeValue::TeletexString(s) => (Tag::TELETEX_STRING, s.as_bytes()),
        AttributeValue::PrintableString(s) => (Tag::PRINTABLE_STRING, s.as_str().as_bytes()),
        AttributeValue::UniversalString(s) => (Tag::UNIVERSAL_STRING, s.as_bytes()),
        AttributeValue::UTF8String(s) => (Tag::UTF8_STRING, s.as_str().as_bytes()),
        AttributeValue::BMPString(s) => (Tag::BMP_STRING, s.as_bytes()),
        AttributeValue::IA5String(s) => (Tag::IA5_STRING, s.as_str().as_bytes()),
        AttributeValue::Unknown(any) => {
            f.write_str("#")?;
            return fmt_hex(f, any.raw());
        }
    };
    // One identifier octet and at most nine of length.
    let mut header = [0u8; 10];
    let mut writer = Writer::new(&mut header);
    let len = u64::try_from(contents.len()).unwrap_or(u64::MAX);
    writer.write_header(Identifier { tag, constructed: false }, len).map_err(|_| fmt::Error)?;
    let header_len = writer.position();
    f.write_str("#")?;
    fmt_hex(f, header.get(..header_len).unwrap_or(&[]))?;
    fmt_hex(f, contents)
}

fn fmt_hex(f: &mut fmt::Formatter<'_>, octets: &[u8]) -> fmt::Result {
    octets.iter().try_for_each(|octet| write!(f, "{octet:02x}"))
}

/// U+2028 and U+2029, the line and paragraph separators, and the characters that mark or
/// set the direction of text: U+061C, U+200E and U+200F, U+202A to U+202E, U+2066 to
/// U+2069.
fn is_separator_or_directional(c: char) -> bool {
    matches!(
        c,
        '\u{2028}' | '\u{2029}'
            | '\u{061C}' | '\u{200E}' | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// The escaping of RFC 4514 Section 2.4.
fn fmt_string_value(f: &mut fmt::Formatter<'_>, chars: impl Iterator<Item = char>) -> fmt::Result {
    let mut chars = chars.peekable();
    let mut first = true;
    while let Some(c) = chars.next() {
        let last = chars.peek().is_none();
        match c {
            // "a space (' ' U+0020) or number sign ('#' U+0023) occurring at the beginning
            // of the string", "a space (' ' U+0020) character occurring at the end of the
            // string"; each "can be prefixed by a backslash".
            ' ' if first || last => f.write_str("\\ ")?,
            '#' if first => f.write_str("\\#")?,
            // "one of the characters '"', '+', ',', ';', '<', '>', or '\'", likewise.
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                f.write_char('\\')?;
                f.write_char(c)?;
            }
            // "the null (U+0000) character", which has only the form of "a backslash and
            // two hex digits", and, as "other characters may be escaped", the other
            // control characters, the line and paragraph separators and the characters
            // that set the direction of text, so that a name is one line read in the order
            // it is written (Section 4's `Before\0dAfter`). "Each octet of the character
            // to be escaped is replaced by a backslash and two hex digits".
            c if c.is_control() || is_separator_or_directional(c) => {
                let mut utf8 = [0u8; 4];
                for octet in c.encode_utf8(&mut utf8).bytes() {
                    write!(f, "\\{octet:02x}")?;
                }
            }
            _ => f.write_char(c)?,
        }
        first = false;
    }
    Ok(())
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
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
///
/// The first step that fails is reported by [`finish`](Self::finish), and the steps after
/// it do nothing. By whichever step it is given, a `countryName` is two characters, and an
/// attribute that RFC 5280 Appendix A.1 gives a minimum length is at least one. The named
/// steps write the type that appendix gives the attribute: a `UTF8String` for a
/// `DirectoryString`, a `PrintableString` for the country and the serial number, an
/// `IA5String` for a domain component and an e-mail address.
#[derive(Debug)]
pub struct NameBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the RDNs from its start.
    len: usize,
    error: Option<PKIXError>,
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
    /// DER order ([`sort_attributes`]), of at most [`MAX_RDN_ATTRIBUTES`].
    pub fn with_rdns(mut self, attributes: &[AttributeTypeAndValue<'_>]) -> Self {
        if self.error.is_some() {
            return self;
        }
        if attributes.is_empty() || attributes.len() > MAX_RDN_ATTRIBUTES {
            self.error = Some(PKIXError::InvalidForCreation(
                "a relative distinguished name has from 1 to MAX_RDN_ATTRIBUTES attributes",
            ));
            return self;
        }
        // X520countryName ::= PrintableString (SIZE (2))
        let short_or_long = |attribute: &AttributeTypeAndValue<'_>| {
            attribute.r#type == ID_AT_COUNTRY_NAME
                && attribute.value.as_str().is_none_or(|country| country.len() != 2)
        };
        if attributes.iter().any(short_or_long) {
            self.error = Some(PKIXError::InvalidForCreation("countryName is two characters"));
            return self;
        }
        if attributes.iter().any(is_below_minimum_length) {
            self.error =
                Some(PKIXError::InvalidForCreation("the attribute is at least one character"));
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
    pub fn with_atv<'v>(self, r#type: OID<'v>, value: impl Into<AttributeValue<'v>>) -> Self {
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
    /// The first failure of a step: [`PKIXError::ASN1`] if the buffer is too small
    /// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)), a
    /// string has a character its type does not, or the attributes of
    /// [`with_rdns`](Self::with_rdns) are not in DER order, and
    /// [`PKIXError::InvalidForCreation`] if a country is not two characters, an attribute with a
    /// minimum length has none, or [`with_rdns`](Self::with_rdns) was given no attributes. The
    /// buffer must also hold the name's own header, of up to four octets for a name under 64 KiB.
    pub fn finish(self) -> Result<Name<'s>, PKIXError> {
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

    fn with_utf8(self, r#type: OID<'_>, text: &str) -> Self {
        self.with_atv(r#type, UTF8String::new(text))
    }

    fn with_printable(mut self, r#type: OID<'_>, text: &str) -> Self {
        match PrintableString::new(text) {
            Ok(text) => self.with_atv(r#type, text),
            Err(e) => {
                self.error.get_or_insert(invalid_value(e));
                self
            }
        }
    }

    fn with_ia5(mut self, r#type: OID<'_>, text: &str) -> Self {
        match IA5String::new(text) {
            Ok(text) => self.with_atv(r#type, text),
            Err(e) => {
                self.error.get_or_insert(invalid_value(e));
                self
            }
        }
    }
}

/// Whether `attribute` has an empty value, and is of a type RFC 5280 Appendix A.1 gives a
/// `SIZE (1..ub)`. Its `DomainComponent` and `X520dnQualifier` have no size.
fn is_below_minimum_length(attribute: &AttributeTypeAndValue<'_>) -> bool {
    const AT_LEAST_ONE: [OID<'static>; 14] = [
        ID_AT_NAME,
        ID_AT_SURNAME,
        ID_AT_GIVEN_NAME,
        ID_AT_INITIALS,
        ID_AT_GENERATION_QUALIFIER,
        ID_AT_COMMON_NAME,
        ID_AT_LOCALITY_NAME,
        ID_AT_STATE_OR_PROVINCE_NAME,
        ID_AT_ORGANIZATION_NAME,
        ID_AT_ORGANIZATIONAL_UNIT_NAME,
        ID_AT_TITLE,
        ID_AT_SERIAL_NUMBER,
        ID_AT_PSEUDONYM,
        ID_EMAIL_ADDRESS,
    ];
    let is_empty = match &attribute.value {
        AttributeValue::TeletexString(s) => s.as_bytes().is_empty(),
        AttributeValue::PrintableString(s) => s.as_str().is_empty(),
        AttributeValue::UniversalString(s) => s.as_bytes().is_empty(),
        AttributeValue::UTF8String(s) => s.as_str().is_empty(),
        AttributeValue::BMPString(s) => s.as_bytes().is_empty(),
        AttributeValue::IA5String(s) => s.as_str().is_empty(),
        AttributeValue::Unknown(value) => value.contents().is_empty(),
    };
    is_empty && AT_LEAST_ONE.contains(&attribute.r#type)
}

fn invalid_value(e: crate::asn1::ValueError) -> PKIXError {
    crate::asn1::Error::new(crate::asn1::ErrorKind::InvalidValue(e), 0).into()
}

impl Name<'_> {
    /// Whether the two are one name by the comparison of RFC 5280 Section 7.1, which path
    /// validation makes of an issuer and a subject: the same attributes in the same order, with
    /// ASCII letters of either case alike, spaces at the ends of a value left out and runs of them
    /// made one, whether a value is a PrintableString, a UTF8String or an IA5String.
    ///
    /// Two names of no attributes match, so a caller that gives a right to whoever has the name
    /// asks [`matches_non_empty`](Self::matches_non_empty). A certificate with an empty subject
    /// has its names in `subjectAltName`, which is not looked at here, whatever the subject is.
    ///
    /// Of the section's string preparation that is all that is done: letters outside ASCII match
    /// in one case only, and a value of another string type only its own encoding. Names that
    /// match need not be equal ([`PartialEq`] compares encodings), so that one cannot stand for the
    /// other where octets are compared or hashed. A CA that takes a request because its subject
    /// matches the one in a certificate it holds should issue under the name as that certificate
    /// has it, and not as the request spells it.
    pub fn matches(&self, other: &Name<'_>) -> bool {
        names_match(self, other)
    }

    /// Whether the two [match](Self::matches) and say something: at least one attribute has a value
    /// of more than spaces, where `CN=` with no characters is one name with every other such. For a
    /// right that whoever has a name is given, such as a new certificate in it. The subject alone
    /// is compared. The names in a `subjectAltName` are neither looked at nor allowed by this.
    pub fn matches_non_empty(&self, other: &Name<'_>) -> bool {
        has_characters(self) && self.matches(other)
    }
}

/// Equal attributes, encoded alike, in the same order. This is not the comparison of RFC 5280
/// Section 7.1, under which names that differ in case or in string type can match:
/// [`matches`](Name::matches).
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

/// The most attributes a [`RelativeDistinguishedName`] is read or written with: the bound
/// on comparing two of them (Section 7.1), which takes each attribute of one to each of the
/// other.
pub const MAX_RDN_ATTRIBUTES: usize = 16;

/// `RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue` (RFC 5280
/// Section 4.1.2.4), of at most [`MAX_RDN_ATTRIBUTES`]: one with more is refused on decode
/// and encode as
/// [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)", validate = within_attribute_bound)]
pub struct RelativeDistinguishedName<'a>(pub SetOf<'a, AttributeTypeAndValue<'a>>);

fn within_attribute_bound(rdn: &RelativeDistinguishedName<'_>) -> bool {
    rdn.0.len() <= MAX_RDN_ATTRIBUTES
}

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
/// [`PKIXError::ASN1`] if `scratch` is too small, with nothing sorted, or an attribute cannot
/// be encoded.
pub fn sort_attributes(
    attributes: &mut [AttributeTypeAndValue<'_>],
    scratch: &mut [u8],
) -> Result<(), PKIXError> {
    sort_der_set_of(attributes, scratch)?;
    Ok(())
}

/// `AttributeTypeAndValue ::= SEQUENCE { type AttributeType, value AttributeValue }` (RFC 5280
/// Section 4.1.2.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct AttributeTypeAndValue<'a> {
    /// `AttributeType ::= OBJECT IDENTIFIER`; the standard ones are in [`crate::x509::oid`].
    pub r#type: OID<'a>,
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
    UTF8String(UTF8String<'a>),
    /// `bmpString BMPString`.
    BMPString(BMPString<'a>),
    /// An IA5String, the type of `domainComponent` and `emailAddress`.
    IA5String(IA5String<'a>),
    /// A value of another type.
    Unknown(Any<'a>),
}

impl<'a> AttributeTypeAndValue<'a> {
    /// The attribute of a type and its value: an [`AttributeValue`] or one of the string
    /// types it has an alternative for.
    pub fn new(r#type: OID<'a>, value: impl Into<AttributeValue<'a>>) -> Self {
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

impl<'a> From<UTF8String<'a>> for AttributeValue<'a> {
    fn from(value: UTF8String<'a>) -> Self {
        AttributeValue::UTF8String(value)
    }
}

impl<'a> From<BMPString<'a>> for AttributeValue<'a> {
    fn from(value: BMPString<'a>) -> Self {
        AttributeValue::BMPString(value)
    }
}

impl<'a> From<IA5String<'a>> for AttributeValue<'a> {
    fn from(value: IA5String<'a>) -> Self {
        AttributeValue::IA5String(value)
    }
}

impl<'a> AttributeValue<'a> {
    /// The text of a `PrintableString`, `UTF8String` or IA5String value; `None` for the
    /// others, whose characters are not `str`.
    pub fn as_str(&self) -> Option<&'a str> {
        match self {
            AttributeValue::PrintableString(s) => Some(s.as_str()),
            AttributeValue::UTF8String(s) => Some(s.as_str()),
            AttributeValue::IA5String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Whether the value is one of `DirectoryString`'s five alternatives.
    pub fn is_directory_string(&self) -> bool {
        !matches!(self, AttributeValue::IA5String(_) | AttributeValue::Unknown(_))
    }
}
