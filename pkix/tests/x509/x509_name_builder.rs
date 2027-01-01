//! `NameBuilder`: the names it writes are the ones `Name::from_rdns` writes and OpenSSL 3.0
//! wrote, and a step that cannot be encoded is reported by `finish`.

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, BMPString, Config, ErrorKind, IA5String, PrintableString, TeletexString, UTF8String,
    UniversalString, decode_from_slice, encode_to_slice,
};
use bouncycastle_pkix::x509::{AttributeTypeAndValue, AttributeValue, Name, NameBuilder, oid};

fn utf8<'a>(r#type: bouncycastle_pkix::asn1::OID<'a>, text: &'a str) -> AttributeTypeAndValue<'a> {
    AttributeTypeAndValue { r#type, value: AttributeValue::UTF8String(UTF8String::new(text)) }
}

fn der(name: &Name<'_>) -> Vec<u8> {
    let mut out = [0u8; 512];
    encode_to_slice(name, &mut out).unwrap().to_vec()
}

fn kind(result: Result<Name<'_>, PKIXError>) -> ErrorKind {
    match result {
        Err(PKIXError::ASN1(e)) => e.kind().clone(),
        other => panic!("an ASN.1 error: {other:?}"),
    }
}

/// `openssl req -subj "/C=AU/O=Example Org/OU=Research/CN=Example CA" -utf8`'s subject:
/// the country a PrintableString, the others UTF8Strings.
const FOUR: [u8; 77] = [
    0x30, 0x4B, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x41, 0x55, 0x31,
    0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x0B, 0x45, 0x78, 0x61, 0x6D, 0x70, 0x6C,
    0x65, 0x20, 0x4F, 0x72, 0x67, 0x31, 0x11, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x08,
    0x52, 0x65, 0x73, 0x65, 0x61, 0x72, 0x63, 0x68, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0C, 0x0A, 0x45, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x20, 0x43, 0x41,
];

fn four(scratch: &mut [u8]) -> Result<Name<'_>, PKIXError> {
    NameBuilder::new(scratch)
        .with_country("AU")
        .with_organization("Example Org")
        .with_organizational_unit("Research")
        .with_common_name("Example CA")
        .finish()
}

#[test]
fn four_components_are_the_name_openssl_wrote() {
    let mut scratch = [0u8; 128];
    let name = four(&mut scratch).unwrap();
    assert_eq!(name.len(), 4);
    assert_eq!(der(&name), FOUR);

    let c = [AttributeTypeAndValue {
        r#type: oid::ID_AT_COUNTRY_NAME,
        value: AttributeValue::PrintableString(PrintableString::new("AU").unwrap()),
    }];
    let o = [utf8(oid::ID_AT_ORGANIZATION_NAME, "Example Org")];
    let ou = [utf8(oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, "Research")];
    let cn = [utf8(oid::ID_AT_COMMON_NAME, "Example CA")];
    let mut other = [0u8; 128];
    assert_eq!(name, Name::from_rdns(&[&c, &o, &ou, &cn], &mut other).unwrap());
}

/// The buffer holds the name exactly, and no less.
#[test]
fn the_buffer_is_the_names_length() {
    let mut exact = [0u8; 77];
    assert_eq!(der(&four(&mut exact).unwrap()), FOUR);
    // One short: the RDNs fit and the header does not.
    let mut short = [0u8; 76];
    assert_eq!(kind(four(&mut short)), ErrorKind::InsufficientSize { required: 77 });
    // Too short for the last RDN.
    let mut short = [0u8; 70];
    assert!(matches!(kind(four(&mut short)), ErrorKind::InsufficientSize { .. }));
    let mut none = [0u8; 0];
    assert!(matches!(kind(four(&mut none)), ErrorKind::InsufficientSize { .. }));
}

/// A name of 128 octets or more has a longer header.
#[test]
fn a_long_name_has_a_long_header() {
    let long = "x".repeat(150);
    let mut scratch = [0u8; 256];
    let name = NameBuilder::new(&mut scratch).with_common_name(&long).finish().unwrap();
    let cn = [utf8(oid::ID_AT_COMMON_NAME, &long)];
    let mut other = [0u8; 256];
    let expected = Name::from_rdns(&[&cn], &mut other).unwrap();
    assert_eq!(name, expected);
    let encoded = der(&name);
    assert_eq!(encoded, der(&expected));
    assert_eq!(encoded[..3], [0x30, 0x81, 0xA4]);
    // Exactly its length again.
    let mut exact = vec![0u8; encoded.len()];
    assert!(NameBuilder::new(&mut exact).with_common_name(&long).finish().is_ok());
    exact.pop();
    assert!(NameBuilder::new(&mut exact).with_common_name(&long).finish().is_err());
}

#[test]
fn every_named_step_writes_its_attribute() {
    let mut scratch = [0u8; 256];
    let name = NameBuilder::new(&mut scratch)
        .with_domain_component("org")
        .with_domain_component("example")
        .with_country("AU")
        .with_state_or_province("Victoria")
        .with_locality("Melbourne")
        .with_organization("Example Org")
        .with_organizational_unit("Research")
        .with_common_name("Example CA")
        .with_serial_number("12345")
        .with_email_address("ca@example.org")
        .with_atv(oid::ID_AT_TITLE, UTF8String::new("Dr"))
        .with_atv(oid::ID_AT_PSEUDONYM, AttributeValue::UTF8String(UTF8String::new("X")))
        .with_rdn(AttributeTypeAndValue::new(oid::ID_AT_SURNAME, UTF8String::new("Y")))
        .finish()
        .unwrap();
    let printable = |text| AttributeValue::PrintableString(PrintableString::new(text).unwrap());
    let ia5 = |text| AttributeValue::IA5String(IA5String::new(text).unwrap());
    let utf8 = |text| AttributeValue::UTF8String(UTF8String::new(text));
    let expected = [
        (oid::ID_DOMAIN_COMPONENT, ia5("org")),
        (oid::ID_DOMAIN_COMPONENT, ia5("example")),
        (oid::ID_AT_COUNTRY_NAME, printable("AU")),
        (oid::ID_AT_STATE_OR_PROVINCE_NAME, utf8("Victoria")),
        (oid::ID_AT_LOCALITY_NAME, utf8("Melbourne")),
        (oid::ID_AT_ORGANIZATION_NAME, utf8("Example Org")),
        (oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, utf8("Research")),
        (oid::ID_AT_COMMON_NAME, utf8("Example CA")),
        (oid::ID_AT_SERIAL_NUMBER, printable("12345")),
        (oid::ID_EMAIL_ADDRESS, ia5("ca@example.org")),
        (oid::ID_AT_TITLE, utf8("Dr")),
        (oid::ID_AT_PSEUDONYM, utf8("X")),
        (oid::ID_AT_SURNAME, utf8("Y")),
    ];
    let rdns: Vec<_> = name.iter().map(|rdn| rdn.unwrap()).collect();
    assert_eq!(rdns.len(), expected.len());
    for (rdn, (r#type, value)) in rdns.iter().zip(expected) {
        let attributes: Vec<_> = rdn.iter().map(|attribute| attribute.unwrap()).collect();
        assert_eq!(attributes, [AttributeTypeAndValue { r#type, value }]);
    }
}

#[test]
fn a_multi_valued_rdn_is_one_set() {
    // DER order: the shorter encoding first.
    let attributes =
        [utf8(oid::ID_AT_COMMON_NAME, "A"), utf8(oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, "BB")];
    let mut scratch = [0u8; 64];
    let name =
        NameBuilder::new(&mut scratch).with_country("AU").with_rdns(&attributes).finish().unwrap();
    assert_eq!(name.len(), 2);
    let rdns: Vec<_> = name.iter().map(|rdn| rdn.unwrap()).collect();
    assert_eq!(rdns[1].len(), 2);

    let reversed = [attributes[1].clone(), attributes[0].clone()];
    let mut scratch = [0u8; 64];
    let unsorted = NameBuilder::new(&mut scratch).with_rdns(&reversed).finish();
    assert_eq!(kind(unsorted), ErrorKind::SetOfNotSorted);
    let mut scratch = [0u8; 64];
    let empty = NameBuilder::new(&mut scratch).with_rdns(&[]).with_country("AU").finish();
    assert!(matches!(empty, Err(PKIXError::InvalidForCreation(_))));
}

#[test]
fn no_steps_are_the_empty_name() {
    let mut scratch = [0u8; 2];
    let name = NameBuilder::new(&mut scratch).finish().unwrap();
    assert!(name.is_empty());
    assert_eq!(der(&name), [0x30, 0x00]);
}

/// The first failure is the one reported, whatever follows it.
#[test]
fn the_first_failure_is_reported() {
    let mut scratch = [0u8; 128];
    let three = NameBuilder::new(&mut scratch).with_country("AUS").with_common_name("x").finish();
    assert_eq!(three, Err(PKIXError::InvalidForCreation("countryName is two characters")));
    let mut scratch = [0u8; 128];
    let one = NameBuilder::new(&mut scratch).with_country("A").finish();
    assert!(matches!(one, Err(PKIXError::InvalidForCreation(_))));

    // The length is the attribute's, by whichever step it comes.
    let mut scratch = [0u8; 128];
    let three = PrintableString::new("AUS").unwrap();
    let by_rdn =
        NameBuilder::new(&mut scratch).with_atv(oid::ID_AT_COUNTRY_NAME, three.clone()).finish();
    assert_eq!(by_rdn, Err(PKIXError::InvalidForCreation("countryName is two characters")));
    let mut scratch = [0u8; 128];
    let by_rdn = NameBuilder::new(&mut scratch)
        .with_rdn(AttributeTypeAndValue::new(oid::ID_AT_COUNTRY_NAME, UTF8String::new("A")))
        .finish();
    assert!(matches!(by_rdn, Err(PKIXError::InvalidForCreation(_))));
    let mut scratch = [0u8; 128];
    // A country is a PrintableString, so a type with no `str` is not one of two characters.
    let teletex = bouncycastle_pkix::asn1::TeletexString::new(b"AUS");
    let by_type =
        NameBuilder::new(&mut scratch).with_atv(oid::ID_AT_COUNTRY_NAME, teletex).finish();
    assert!(matches!(by_type, Err(PKIXError::InvalidForCreation(_))));
    let mut scratch = [0u8; 128];
    let country =
        AttributeTypeAndValue { r#type: oid::ID_AT_COUNTRY_NAME, value: three.clone().into() };
    let attributes = [utf8(oid::ID_AT_COMMON_NAME, "A"), country];
    let by_rdns = NameBuilder::new(&mut scratch).with_rdns(&attributes).finish();
    assert!(matches!(by_rdns, Err(PKIXError::InvalidForCreation(_))));
    // Two characters pass, and another attribute's length is its own.
    let mut scratch = [0u8; 128];
    let name = NameBuilder::new(&mut scratch)
        .with_atv(oid::ID_AT_COUNTRY_NAME, PrintableString::new("AU").unwrap())
        .with_atv(oid::ID_AT_ORGANIZATION_NAME, three)
        .finish();
    assert!(name.is_ok());

    // Two characters, one of them not a PrintableString's.
    let mut scratch = [0u8; 128];
    let at = NameBuilder::new(&mut scratch).with_country("A@").finish();
    assert!(matches!(kind(at), ErrorKind::InvalidValue(_)));
    let mut scratch = [0u8; 128];
    let serial = NameBuilder::new(&mut scratch).with_serial_number("a_b").finish();
    assert!(matches!(kind(serial), ErrorKind::InvalidValue(_)));
    let mut scratch = [0u8; 128];
    let dc = NameBuilder::new(&mut scratch).with_domain_component("ex\u{e9}mple").finish();
    assert!(matches!(kind(dc), ErrorKind::InvalidValue(_)));
    let mut scratch = [0u8; 128];
    let mail = NameBuilder::new(&mut scratch).with_email_address("\u{e9}@example.org").finish();
    assert!(matches!(kind(mail), ErrorKind::InvalidValue(_)));

    // A bad string, then a bad country: the string's error stays.
    let mut scratch = [0u8; 128];
    let first = NameBuilder::new(&mut scratch).with_serial_number("a_b").with_country("AUS");
    assert!(matches!(kind(first.finish()), ErrorKind::InvalidValue(_)));
    // A buffer too small, then a bad country: the buffer's error stays.
    let mut scratch = [0u8; 4];
    let first = NameBuilder::new(&mut scratch).with_common_name("Example CA").with_country("AUS");
    assert!(matches!(kind(first.finish()), ErrorKind::InsufficientSize { .. }));
    // A bad country, then steps that would fit: nothing more is written, and it fails.
    let mut scratch = [0u8; 128];
    let first = NameBuilder::new(&mut scratch).with_country("AUS").with_serial_number("a_b");
    assert!(matches!(first.finish(), Err(PKIXError::InvalidForCreation(_))));
}

const TOO_SHORT: PKIXError =
    PKIXError::InvalidForCreation("the attribute is at least one character");

/// RFC 5280 Appendix A.1: `SIZE (1..ub)`, by whichever step the attribute is given.
#[test]
fn an_attribute_with_a_minimum_length_is_not_empty() {
    use bouncycastle_pkix::asn1::{Any, BMPString, TeletexString, UniversalString};
    type Step = for<'s> fn(NameBuilder<'s>) -> NameBuilder<'s>;
    let named: [Step; 7] = [
        |b| b.with_state_or_province(""),
        |b| b.with_locality(""),
        |b| b.with_organization(""),
        |b| b.with_organizational_unit(""),
        |b| b.with_common_name(""),
        |b| b.with_serial_number(""),
        |b| b.with_email_address(""),
    ];
    for step in named {
        let mut scratch = [0u8; 64];
        assert_eq!(step(NameBuilder::new(&mut scratch)).finish(), Err(TOO_SHORT));
    }

    let with_minimum = [
        oid::ID_AT_NAME,
        oid::ID_AT_SURNAME,
        oid::ID_AT_GIVEN_NAME,
        oid::ID_AT_INITIALS,
        oid::ID_AT_GENERATION_QUALIFIER,
        oid::ID_AT_COMMON_NAME,
        oid::ID_AT_LOCALITY_NAME,
        oid::ID_AT_STATE_OR_PROVINCE_NAME,
        oid::ID_AT_ORGANIZATION_NAME,
        oid::ID_AT_ORGANIZATIONAL_UNIT_NAME,
        oid::ID_AT_TITLE,
        oid::ID_AT_SERIAL_NUMBER,
        oid::ID_AT_PSEUDONYM,
        oid::ID_EMAIL_ADDRESS,
    ];
    for r#type in with_minimum {
        let mut scratch = [0u8; 64];
        let none = NameBuilder::new(&mut scratch).with_atv(r#type.clone(), UTF8String::new(""));
        assert_eq!(none.finish(), Err(TOO_SHORT), "{type:?}");
        // One character is enough, a space among them.
        let mut scratch = [0u8; 64];
        let one = NameBuilder::new(&mut scratch).with_atv(r#type.clone(), UTF8String::new(" "));
        assert!(one.finish().is_ok(), "{type:?}");
    }

    let every_alternative: [AttributeValue<'_>; 7] = [
        TeletexString::new(b"").into(),
        PrintableString::new("").unwrap().into(),
        UniversalString::new(&[]).unwrap().into(),
        UTF8String::new("").into(),
        BMPString::new(&[]).unwrap().into(),
        IA5String::new("").unwrap().into(),
        AttributeValue::Unknown(Any::from_der(&[0x0C, 0x00]).unwrap()),
    ];
    for value in every_alternative {
        let mut scratch = [0u8; 64];
        let none = NameBuilder::new(&mut scratch).with_atv(oid::ID_AT_COMMON_NAME, value.clone());
        assert_eq!(none.finish(), Err(TOO_SHORT), "{value:?}");
    }

    // In a multi-valued RDN, the other attribute with a value.
    let attributes = [utf8(oid::ID_AT_COMMON_NAME, ""), utf8(oid::ID_AT_ORGANIZATION_NAME, "A")];
    let mut scratch = [0u8; 64];
    assert_eq!(NameBuilder::new(&mut scratch).with_rdns(&attributes).finish(), Err(TOO_SHORT));
}

/// RFC 5280 gives these no minimum, and a name that holds an empty attribute is still read.
#[test]
fn an_empty_attribute_is_written_where_it_may_be_and_read_anywhere() {
    let mut scratch = [0u8; 64];
    let name = NameBuilder::new(&mut scratch)
        .with_domain_component("")
        .with_atv(oid::ID_AT_DN_QUALIFIER, PrintableString::new("").unwrap())
        .finish();
    assert_eq!(name.unwrap().len(), 2);

    // commonName, a UTF8String of no octets.
    let encoded = [0x30, 0x0B, 0x31, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x00];
    let name: Name<'_> = decode_from_slice(&encoded, &Config::DER).unwrap();
    assert_eq!(name.len(), 1);
}

/// Each string type an attribute value has an alternative for converts to that alternative.
#[test]
fn string_types_convert_to_their_alternative() {
    use bouncycastle_pkix::asn1::{BMPString, TeletexString, UniversalString};
    let printable = PrintableString::new("a").unwrap();
    let ia5 = IA5String::new("a").unwrap();
    let bmp = BMPString::new(&[0, b'a']).unwrap();
    let universal = UniversalString::new(&[0, 0, 0, b'a']).unwrap();
    assert_eq!(
        AttributeValue::from(UTF8String::new("a")),
        AttributeValue::UTF8String(UTF8String::new("a"))
    );
    assert_eq!(AttributeValue::from(printable.clone()), AttributeValue::PrintableString(printable));
    assert_eq!(AttributeValue::from(ia5.clone()), AttributeValue::IA5String(ia5));
    assert_eq!(AttributeValue::from(bmp.clone()), AttributeValue::BMPString(bmp));
    assert_eq!(AttributeValue::from(universal.clone()), AttributeValue::UniversalString(universal));
    assert_eq!(
        AttributeValue::from(TeletexString::new(b"a")),
        AttributeValue::TeletexString(TeletexString::new(b"a"))
    );
}

/// RFC 5280 Section 7.1's comparison against equality: what is one name under it, and what is not.
#[test]
fn names_match_by_rfc_5280() {
    let attribute = |r#type, value| AttributeTypeAndValue { r#type, value };
    let (cn, o) = (oid::ID_AT_COMMON_NAME, oid::ID_AT_ORGANIZATION_NAME);
    let printable = |text| AttributeValue::PrintableString(PrintableString::new(text).unwrap());
    let ia5 = |text| AttributeValue::IA5String(IA5String::new(text).unwrap());
    let utf8 = |text| AttributeValue::UTF8String(UTF8String::new(text));
    let compared = |a: &[&[AttributeTypeAndValue<'_>]], b: &[&[AttributeTypeAndValue<'_>]]| {
        let (mut x, mut y) = ([0u8; 128], [0u8; 128]);
        let (a, b) = (Name::from_rdns(a, &mut x).unwrap(), Name::from_rdns(b, &mut y).unwrap());
        assert_eq!(a.matches(&b), b.matches(&a));
        assert!(a.matches(&a) && b.matches(&b));
        for (a, b) in [(&a, &b), (&b, &a), (&a, &a)] {
            assert_eq!(a.matches_non_empty(b), a.matches(b) && !a.is_empty());
        }
        (a.matches(&b), a == b)
    };
    // Two names of nothing are one, but not for `matches_non_empty`.
    assert_eq!(compared(&[], &[]), (true, true));
    let name = [attribute(cn.clone(), utf8("Example CA"))];
    let org = [attribute(o.clone(), utf8("Example"))];
    for (value, expected) in [
        (utf8("Example CA"), (true, true)),
        (utf8("EXAMPLE ca"), (true, false)),
        (utf8("  Example   CA "), (true, false)),
        (printable("Example CA"), (true, false)),
        (ia5("example ca"), (true, false)),
        (utf8("ExampleCA"), (false, false)),
        (utf8("Example CB"), (false, false)),
        (utf8("Example"), (false, false)),
    ] {
        assert_eq!(compared(&[&name], &[&[attribute(cn.clone(), value)]]), expected);
    }
    // Another type of attribute, another order, and one relative name more.
    let other = [attribute(o, utf8("Example CA"))];
    assert_eq!(compared(&[&name], &[&other]), (false, false));
    assert_eq!(compared(&[&org, &name], &[&name, &org]), (false, false));
    assert_eq!(compared(&[&org, &name], &[&org]), (false, false));
    assert_eq!(compared(&[&org, &name], &[&org, &name]), (true, true));
    // Only ASCII is folded.
    let lower = [attribute(cn.clone(), utf8("caf\u{e9}"))];
    let upper = [attribute(cn, utf8("CAF\u{c9}"))];
    assert_eq!(compared(&[&lower], &[&upper]), (false, false));

    // A name whose values have no characters says as little as an empty one, in every string type.
    fn non_empty<'a>(values: &[AttributeValue<'a>]) -> bool {
        let cn = |value: &AttributeValue<'a>| {
            [AttributeTypeAndValue::new(oid::ID_AT_COMMON_NAME, value.clone())]
        };
        let rdns: Vec<_> = values.iter().map(cn).collect();
        let rdns: Vec<&[_]> = rdns.iter().map(|rdn| &rdn[..]).collect();
        let mut scratch = [0u8; 128];
        let name = Name::from_rdns(&rdns, &mut scratch).unwrap();
        assert!(name.matches(&name));
        name.matches_non_empty(&name)
    }
    let bmp = |octets| AttributeValue::BMPString(BMPString::new(octets).unwrap());
    let universal = |octets| AttributeValue::UniversalString(UniversalString::new(octets).unwrap());
    let teletex = |octets| AttributeValue::TeletexString(TeletexString::new(octets));
    let unknown = |der| AttributeValue::Unknown(Any::from_der(der).unwrap());
    for empty in [
        utf8(""),
        utf8("  "),
        printable(""),
        ia5(""),
        bmp(&[]),
        universal(&[]),
        teletex(&[]),
        unknown(&[0x05, 0]),
    ] {
        assert!(!non_empty(std::slice::from_ref(&empty)), "{empty:?}");
        assert!(non_empty(&[empty, utf8("x")]));
    }
    for value in [
        utf8(" x"),
        printable("x"),
        ia5("x"),
        bmp(&[0, 0x78]),
        universal(&[0, 0, 0, 0x78]),
        teletex(b"x"),
        unknown(&[0x02, 1, 5]),
    ] {
        assert!(non_empty(std::slice::from_ref(&value)), "{value:?}");
    }
}
