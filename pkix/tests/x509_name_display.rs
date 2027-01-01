//! `Name`'s `Display`: the string of RFC 4514 Section 2, checked against the examples of its
//! Section 4, OpenSSL's `-nameopt RFC2253` and bc-java's `RFC4519Style`.

#[path = "x509_common/mod.rs"]
mod common;

use std::process::Command;

use bouncycastle_pkix::asn1::{
    Any, BMPString, Config, ErrorKind, IA5String, OID, PrintableString, SequenceOf, SetOf,
    TeletexString, UTF8String, UniversalString, decode_from_slice, encode_to_slice,
    oid as asn1_oid,
};
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, Certificate, MAX_RDNS, Name, NameBuilder,
    RelativeDistinguishedName, oid,
};
use common::{seq, tlv};

const UID: OID<'static> = asn1_oid!("0.9.2342.19200300.100.1.1");
const STREET: OID<'static> = asn1_oid!("2.5.4.9");
/// A type `Name` has no short name for.
const BUSINESS_CATEGORY: OID<'static> = asn1_oid!("2.5.4.15");

fn utf8<'a>(r#type: OID<'a>, text: &'a str) -> AttributeTypeAndValue<'a> {
    AttributeTypeAndValue::new(r#type, UTF8String::new(text))
}

/// The name of one `commonName`, a UTF8String, printed.
fn cn(text: &str) -> String {
    let mut scratch = vec![0u8; text.len() + 32];
    NameBuilder::new(&mut scratch).with_common_name(text).finish().unwrap().to_string()
}

/// The name of one attribute, printed.
fn one<'v>(r#type: OID<'v>, value: impl Into<AttributeValue<'v>>) -> String {
    let mut scratch = [0u8; 512];
    NameBuilder::new(&mut scratch).with_atv(r#type, value).finish().unwrap().to_string()
}

fn der(name: &Name<'_>) -> Vec<u8> {
    let mut out = [0u8; 512];
    encode_to_slice(name, &mut out).unwrap().to_vec()
}

/// `example.net`'s two components, to which each example adds its own.
fn example_net(scratch: &mut [u8]) -> NameBuilder<'_> {
    NameBuilder::new(scratch).with_domain_component("net").with_domain_component("example")
}

/// The first four names of RFC 4514 Section 4, with the strings it gives for them.
fn section_4_names(mut each: impl FnMut(&Name<'_>, &str)) {
    let mut scratch = [0u8; 256];
    let name = example_net(&mut scratch).with_atv(UID, UTF8String::new("jsmith")).finish();
    each(&name.unwrap(), "UID=jsmith,DC=example,DC=net");

    // "the first RDN is multi-valued": the first written, the last of the sequence.
    let sales = [
        utf8(oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, "Sales"),
        utf8(oid::ID_AT_COMMON_NAME, "J.  Smith"),
    ];
    let name = example_net(&mut scratch).with_rdns(&sales).finish();
    each(&name.unwrap(), "OU=Sales+CN=J.  Smith,DC=example,DC=net");

    let name = example_net(&mut scratch).with_common_name("James \"Jim\" Smith, III").finish();
    each(&name.unwrap(), r#"CN=James \"Jim\" Smith\, III,DC=example,DC=net"#);

    let name = example_net(&mut scratch).with_common_name("Before\rAfter").finish();
    each(&name.unwrap(), r"CN=Before\0dAfter,DC=example,DC=net");
}

#[test]
fn the_examples_of_rfc_4514_section_4() {
    section_4_names(|name, expected| assert_eq!(name.to_string(), expected));

    // "the type in the RDN is unrecognized, and the value is the BER encoding of an OCTET
    // STRING containing two octets, 0x48 and 0x69".
    let octets = Any::from_der(&[0x04, 0x02, 0x48, 0x69]).unwrap();
    let unrecognized = one(asn1_oid!("1.3.6.1.4.1.1466.0"), AttributeValue::Unknown(octets));
    assert_eq!(unrecognized, "1.3.6.1.4.1.1466.0=#04024869");

    // The last, `CN=Lu\C4\8Di\C4\87`, is how the name "could be encoded in printable ASCII":
    // its UTF-8, 4C 75 C4 8D 69 C4 87, is written here as it is.
    let lucic = cn("Lu\u{10D}i\u{107}");
    assert_eq!(lucic, "CN=Lu\u{10D}i\u{107}");
    assert_eq!(lucic.as_bytes(), b"CN=Lu\xC4\x8Di\xC4\x87");
}

#[test]
fn the_last_rdn_is_first_and_the_empty_name_is_the_empty_string() {
    let mut scratch = [0u8; 512];
    assert_eq!(NameBuilder::new(&mut scratch).finish().unwrap().to_string(), "");
    assert_eq!(Name::from_rdns(&[], &mut scratch).unwrap().to_string(), "");

    // Every count up to 20, so that each way the sequence divides is reversed.
    let labels: Vec<String> = (0..20).map(|i| format!("o{i}")).collect();
    for count in 1..=labels.len() {
        let mut builder = NameBuilder::new(&mut scratch);
        for label in &labels[..count] {
            builder = builder.with_organization(label);
        }
        let expected: Vec<String> =
            labels[..count].iter().rev().map(|label| format!("O={label}")).collect();
        assert_eq!(builder.finish().unwrap().to_string(), expected.join(","));
    }
}

#[test]
fn the_attributes_of_an_rdn_are_joined_by_a_plus_in_their_encoded_order() {
    let mut scratch = [0u8; 256];
    // DER order is by encoding, here by length: L, CN, OU.
    let three = [
        utf8(oid::ID_AT_LOCALITY_NAME, "x"),
        utf8(oid::ID_AT_COMMON_NAME, "yy"),
        utf8(oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, "zzz"),
    ];
    let name = NameBuilder::new(&mut scratch)
        .with_country("AU")
        .with_rdns(&three)
        .with_organization("Example")
        .finish()
        .unwrap();
    assert_eq!(name.to_string(), "O=Example,L=x+CN=yy+OU=zzz,C=AU");
}

#[test]
fn the_short_names_are_those_of_rfc_4514_section_3() {
    let named = [
        (oid::ID_AT_COMMON_NAME, "CN"),
        (oid::ID_AT_LOCALITY_NAME, "L"),
        (oid::ID_AT_STATE_OR_PROVINCE_NAME, "ST"),
        (oid::ID_AT_ORGANIZATION_NAME, "O"),
        (oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, "OU"),
        (oid::ID_AT_COUNTRY_NAME, "C"),
        (STREET, "STREET"),
        (oid::ID_DOMAIN_COMPONENT, "DC"),
        (UID, "UID"),
    ];
    for (r#type, name) in named {
        assert_eq!(one(r#type, UTF8String::new("vv")), format!("{name}=vv"));
    }
}

/// The other attribute types of RFC 5280 Section 4.1.2.4, each under the descriptor RFC 4519
/// Section 2 gives it, and `pseudonym` and `emailAddress`, which RFC 4519 does not have,
/// as OpenSSL 3.0.13 prints them. Their values are printed as the table's are.
#[test]
fn the_other_attribute_types_of_rfc_5280_are_named() {
    let named = [
        (oid::ID_AT_SERIAL_NUMBER, "2.5.4.5", "serialNumber"),
        (oid::ID_AT_DN_QUALIFIER, "2.5.4.46", "dnQualifier"),
        (oid::ID_AT_TITLE, "2.5.4.12", "title"),
        (oid::ID_AT_SURNAME, "2.5.4.4", "sn"),
        (oid::ID_AT_GIVEN_NAME, "2.5.4.42", "givenName"),
        (oid::ID_AT_INITIALS, "2.5.4.43", "initials"),
        (oid::ID_AT_GENERATION_QUALIFIER, "2.5.4.44", "generationQualifier"),
        (oid::ID_AT_PSEUDONYM, "2.5.4.65", "pseudonym"),
        (oid::ID_EMAIL_ADDRESS, "1.2.840.113549.1.9.1", "emailAddress"),
    ];
    for (r#type, dotted, name) in named {
        assert_eq!(r#type.to_string(), dotted);
        assert_eq!(one(r#type.clone(), UTF8String::new("vv")), format!("{name}=vv"));
        let printable = PrintableString::new("a, b").unwrap();
        assert_eq!(one(r#type.clone(), printable), format!(r"{name}=a\, b"));
        let ia5 = IA5String::new("a@b.example").unwrap();
        assert_eq!(one(r#type.clone(), ia5), format!("{name}=a@b.example"));
        let bmp = BMPString::new(&[0x00, 0x53, 0x01, 0x0D]).unwrap();
        assert_eq!(one(r#type.clone(), bmp), format!("{name}=S\u{10D}"));
        let universal = UniversalString::new(&[0x00, 0x01, 0xF6, 0x00]).unwrap();
        assert_eq!(one(r#type.clone(), universal), format!("{name}=\u{1F600}"));
        // A TeletexString, and a value that is not a string, are their DER in hex.
        assert_eq!(one(r#type.clone(), TeletexString::new(b"Sam")), format!("{name}=#140353616d"));
        let integer = Any::from_der(&[0x02, 0x01, 0x05]).unwrap();
        assert_eq!(one(r#type, AttributeValue::Unknown(integer)), format!("{name}=#020105"));
    }
}

#[test]
fn an_attribute_with_no_short_name_is_its_dotted_type_and_its_der_in_hex() {
    // Each string type, under a type with no short name here: tag, length, contents.
    let name = PrintableString::new("Smith").unwrap();
    assert_eq!(one(oid::ID_AT_NAME, name), "2.5.4.41=#1305536d697468");
    let address = IA5String::new("a@b.example").unwrap();
    assert_eq!(one(BUSINESS_CATEGORY, address), "2.5.4.15=#160b6140622e6578616d706c65");
    assert_eq!(one(BUSINESS_CATEGORY, UTF8String::new("\u{10D}")), "2.5.4.15=#0c02c48d");
    assert_eq!(one(BUSINESS_CATEGORY, TeletexString::new(b"Sam")), "2.5.4.15=#140353616d");
    let bmp = BMPString::new(&[0x00, 0x53, 0x01, 0x0D]).unwrap();
    assert_eq!(one(BUSINESS_CATEGORY, bmp), "2.5.4.15=#1e040053010d");
    let universal = UniversalString::new(&[0x00, 0x01, 0xF6, 0x00]).unwrap();
    assert_eq!(one(BUSINESS_CATEGORY, universal), "2.5.4.15=#1c040001f600");
    // An empty value, and lengths in the short form's last and the long forms' first.
    assert_eq!(one(BUSINESS_CATEGORY, UTF8String::new("")), "2.5.4.15=#0c00");
    for (len, header) in [(127, "0c7f"), (128, "0c8180"), (256, "0c820100")] {
        let text = "a".repeat(len);
        let expected = format!("2.5.4.15=#{header}{}", "61".repeat(len));
        assert_eq!(one(BUSINESS_CATEGORY, UTF8String::new(&text)), expected);
    }
    // A value of another type is printed as it was read.
    let integer = Any::from_der(&[0x02, 0x01, 0x05]).unwrap();
    assert_eq!(one(BUSINESS_CATEGORY, AttributeValue::Unknown(integer)), "2.5.4.15=#020105");
}

#[test]
fn a_value_that_is_not_a_string_here_is_its_der_in_hex_under_a_short_name_too() {
    let integer = Any::from_der(&[0x02, 0x01, 0x05]).unwrap();
    assert_eq!(one(oid::ID_AT_COMMON_NAME, AttributeValue::Unknown(integer)), "CN=#020105");
    // A NumericString is not one of the attribute's string types.
    let numeric = Any::from_der(&[0x12, 0x02, 0x34, 0x32]).unwrap();
    assert_eq!(one(oid::ID_AT_COMMON_NAME, AttributeValue::Unknown(numeric)), "CN=#12023432");
    // A TeletexString's octets are not read as characters.
    assert_eq!(one(oid::ID_AT_COMMON_NAME, TeletexString::new(b"Sam")), "CN=#140353616d");
}

#[test]
fn the_ucs_string_types_are_converted_to_utf_8() {
    // "S", U+010D and a comma, which is escaped after the conversion.
    let bmp = BMPString::new(&[0x00, 0x53, 0x01, 0x0D, 0x00, 0x2C]).unwrap();
    assert_eq!(one(oid::ID_AT_COMMON_NAME, bmp), "CN=S\u{10D}\\,");
    let universal =
        UniversalString::new(&[0x00, 0x00, 0x00, 0x23, 0x00, 0x01, 0xF6, 0x00]).unwrap();
    assert_eq!(one(oid::ID_AT_ORGANIZATION_NAME, universal), "O=\\#\u{1F600}");
    let printable = PrintableString::new("a+b ").unwrap();
    assert_eq!(one(oid::ID_AT_STATE_OR_PROVINCE_NAME, printable), "ST=a\\+b\\ ");
    assert_eq!(one(oid::ID_DOMAIN_COMPONENT, IA5String::new("a;b").unwrap()), r"DC=a\;b");
}

#[test]
fn each_character_section_2_4_lists_is_escaped() {
    // "a space (' ' U+0020) or number sign ('#' U+0023) occurring at the beginning".
    assert_eq!(cn(" a"), r"CN=\ a");
    assert_eq!(cn("#a"), r"CN=\#a");
    assert_eq!(cn("  a"), r"CN=\  a");
    assert_eq!(cn("##"), r"CN=\##");
    // "a space (' ' U+0020) character occurring at the end".
    assert_eq!(cn("a "), r"CN=a\ ");
    assert_eq!(cn("a  "), r"CN=a \ ");
    assert_eq!(cn("a#"), "CN=a#");
    assert_eq!(cn(" "), r"CN=\ ");
    assert_eq!(cn("  "), r"CN=\ \ ");
    assert_eq!(cn("#"), r"CN=\#");
    // Neither is escaped inside the string, nor is `=`.
    assert_eq!(cn("a b#c=d"), "CN=a b#c=d");
    // "one of the characters '"', '+', ',', ';', '<', '>', or '\'".
    for special in ['"', '+', ',', ';', '<', '>', '\\'] {
        assert_eq!(cn(&format!("a{special}b")), format!("CN=a\\{special}b"));
        assert_eq!(cn(&special.to_string()), format!("CN=\\{special}"));
    }
    // "the null (U+0000) character", and the other ASCII control characters.
    assert_eq!(cn("a\0b"), r"CN=a\00b");
    assert_eq!(cn("\u{1}\t\n\u{1F}\u{7F}"), r"CN=\01\09\0a\1f\7f");
    // The control characters past ASCII, each octet of their UTF-8.
    assert_eq!(cn("a\u{80}\u{85}\u{9F}b"), r"CN=a\c2\80\c2\85\c2\9fb");
    // The line and paragraph separators, and what marks or sets the direction of text.
    assert_eq!(cn("a\u{2028}\u{2029}b"), r"CN=a\e2\80\a8\e2\80\a9b");
    assert_eq!(cn("\u{061C}\u{200E}\u{200F}"), r"CN=\d8\9c\e2\80\8e\e2\80\8f");
    for (c, last) in
        ('\u{202A}'..='\u{202E}').zip(0xAAu8..).chain(('\u{2066}'..='\u{2069}').zip(0xA6u8..))
    {
        let lead = if c < '\u{2066}' { 0x80 } else { 0x81 };
        assert_eq!(cn(&c.to_string()), format!("CN=\\e2\\{lead:02x}\\{last:02x}"));
    }
    // Nothing else is: the printable ASCII on either side of them, what is on either side
    // of each range past ASCII, and other text.
    let plain =
        "!~\u{A0}\u{E9}\u{061B}\u{061D}\u{200D}\u{2010}\u{2027}\u{202F}\u{2065}\u{206A}\u{4E2D}";
    assert_eq!(cn(plain), format!("CN={plain}"));
    // `NameBuilder` writes no empty commonName.
    let mut scratch = [0u8; 32];
    let empty = Name::from_rdns(&[&[utf8(oid::ID_AT_COMMON_NAME, "")]], &mut scratch).unwrap();
    assert_eq!(empty.to_string(), "CN=");
}

#[cfg(feature = "alloc")]
#[test]
fn to_rfc4514_string_is_what_is_printed() {
    section_4_names(|name, expected| {
        assert_eq!(name.to_rfc4514_string(), expected);
        assert_eq!(name.to_rfc4514_string(), name.to_string());
    });
}

/// One attribute of a `commonName`, a UTF8String.
fn cn_attribute(text: &str) -> Vec<u8> {
    seq(&[&tlv(0x06, &[0x55, 0x04, 0x03]), &tlv(0x0C, text.as_bytes())])
}

fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

#[test]
fn what_does_not_decode_is_a_marker() {
    let print = |der: &[u8]| decode_from_slice::<Name<'_>>(der, &Config::DER).unwrap().to_string();
    let [a, b, c] = ["a", "b", "c"].map(|text| set(&[&cn_attribute(text)]));
    assert_eq!(print(&seq(&[&a, &b, &c])), "CN=c,CN=b,CN=a");

    // An RDN that is not a SET, and one with no attribute: the marker is that RDN and
    // those after it.
    let integer = tlv(0x02, &[0x00]);
    assert_eq!(print(&seq(&[&a, &b, &integer, &c])), "<undecodable>,CN=b,CN=a");
    assert_eq!(print(&seq(&[&a, &set(&[]), &c])), "<undecodable>,CN=a");
    assert_eq!(print(&seq(&[&integer, &a])), "<undecodable>");

    // An attribute that is not a SEQUENCE, after one that is: the marker is that attribute
    // and those after it, and the other RDNs are printed.
    let mixed = set(&[&cn_attribute("b"), &set(&[]), &set(&[&integer])]);
    assert_eq!(print(&seq(&[&a, &mixed, &c])), "CN=c,CN=b+<undecodable>,CN=a");
    let only = set(&[&integer]);
    assert_eq!(print(&seq(&[&a, &only])), "<undecodable>,CN=a");
    // An attribute whose type is not an OBJECT IDENTIFIER.
    let no_type = set(&[&seq(&[&integer, &integer])]);
    assert_eq!(print(&seq(&[&no_type])), "<undecodable>");
}

/// `openssl x509 -inform DER -in <file> -noout -subject -nameopt RFC2253` from OpenSSL
/// 3.0.13, without its `subject=`, for certificates of `bc-test-data/PKITS/certs`.
const OPENSSL_SUBJECTS: [(&str, &str); 4] = [
    ("ValidCertificatePathTest1EE.crt", "CN=Valid EE Certificate Test1,O=Test Certificates,C=US"),
    (
        "ValidUTF8StringEncodedNamesTest9EE.crt",
        "CN=Valid UTF8String Encoded Names EE Certificate Test9,O=Test Certificates,C=US",
    ),
    (
        "ValidBasicSelfIssuedOldWithNewTest1EE.crt",
        "CN=Valid Basic Self-Issued Old With New EE Certificate Test1,O=Test Certificates,C=US",
    ),
    // subjectAltName only.
    ("ValidDNnameConstraintsTest14EE.crt", ""),
];

#[test]
fn the_subjects_of_certificates_are_what_openssl_prints() {
    for (file, expected) in OPENSSL_SUBJECTS {
        let der = common::pkits_cert(file);
        let certificate = Certificate::from_der(&der).unwrap();
        assert_eq!(certificate.tbs().subject.to_string(), expected, "{file}");
    }
}

/// `openssl x509 -inform DER -in <file> -noout -subject -nameopt RFC2253` from OpenSSL
/// 3.0.13 for the PKITS certificates whose subjects have a type outside RFC 4514 Section
/// 3's table.
const OPENSSL_SUBJECTS_OUTSIDE_THE_TABLE: [(&str, &str); 3] = [
    (
        "RFC3280MandatoryAttributeTypesCACert.crt",
        "dnQualifier=CA,serialNumber=345,ST=Maryland,DC=testcertificates,DC=gov,\
         O=Test Certificates,C=US",
    ),
    (
        "RFC3280OptionalAttributeTypesCACert.crt",
        "title=M.D.,generationQualifier=III,SN=CA,pseudonym=Fictitious,initials=Q,GN=John,\
         L=Gaithersburg,O=Test Certificates,C=US",
    ),
    (
        "InvalidDNandRFC822nameConstraintsTest29EE.crt",
        "emailAddress=Test29EE@invalidcertificates.gov,\
         CN=Invalid DN and RFC822 nameConstraints EE Certificate Test29,OU=permittedSubtree1,\
         O=Test Certificates,C=US",
    ),
];

/// The types outside the table print as OpenSSL prints them but for two it has short names
/// of its own for, `SN` and `GN`, which are RFC 4519's `sn` and `givenName` here.
#[test]
fn the_subjects_with_types_outside_the_table_are_what_openssl_prints_but_for_two_names() {
    for (file, openssl) in OPENSSL_SUBJECTS_OUTSIDE_THE_TABLE {
        let der = common::pkits_cert(file);
        let certificate = Certificate::from_der(&der).unwrap();
        let expected = openssl.replace(",SN=", ",sn=").replace(",GN=", ",givenName=");
        assert_eq!(certificate.tbs().subject.to_string(), expected, "{file}");
    }
    let renamed = |i: usize| {
        let openssl = OPENSSL_SUBJECTS_OUTSIDE_THE_TABLE[i].1;
        openssl.matches(",SN=").count() + openssl.matches(",GN=").count()
    };
    assert_eq!([renamed(0), renamed(1), renamed(2)], [0, 2, 0]);
}

/// bc-java's `RFC4519Style` prints the same strings but for three choices RFC 4514 leaves
/// open: its short names for Section 3's table are in lower case, it escapes `=`, and it
/// does not escape a control character. It has RFC 4519's names for the types beyond the
/// table and none for `pseudonym` and `emailAddress`, which it prints dotted, with their
/// strings. Checked when `BC_JAVA_CLASSPATH` names its jars and `java` (11 or later, which
/// runs a source file) is on the path.
#[test]
fn names_print_as_bc_java_prints_them() {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return;
    };
    // The string printed here with its short names in lower case.
    let lower_types = |ours: String| {
        let mut theirs = format!(",{ours}");
        for name in ["UID", "DC", "CN", "OU", "STREET", "C"] {
            for separator in [",", "+"] {
                let lower = format!("{separator}{}=", name.to_lowercase());
                theirs = theirs.replace(&format!("{separator}{name}="), &lower);
            }
        }
        theirs[1..].to_string()
    };
    let mut names: Vec<(Vec<u8>, String)> = Vec::new();
    section_4_names(|name, _| names.push((der(name), lower_types(name.to_string()))));
    assert_eq!(names[3].1, r"cn=Before\0dAfter,dc=example,dc=net");
    names[3].1 = "cn=Before\rAfter,dc=example,dc=net".to_string();

    let mut scratch = [0u8; 256];
    assert_eq!(NameBuilder::new(&mut scratch).finish().unwrap().to_string(), "");
    names.push((vec![0x30, 0x00], String::new()));
    for text in [" a ", "#a", "a#b=c", "a+b,c;d<e>f\\g\"h", "Lu\u{10D}i\u{107}"] {
        let name = NameBuilder::new(&mut scratch)
            .with_country("AU")
            .with_atv(STREET, UTF8String::new(text))
            .finish()
            .unwrap();
        names.push((der(&name), lower_types(name.to_string())));
    }
    assert_eq!(names[7].1, "street=a#b=c,c=AU");
    names[7].1 = r"street=a#b\=c,c=AU".to_string();
    let bmp = BMPString::new(&[0x00, 0x53, 0x01, 0x0D, 0x00, 0x2C]).unwrap();
    let name = NameBuilder::new(&mut scratch).with_atv(oid::ID_AT_COMMON_NAME, bmp).finish();
    let name = name.unwrap();
    names.push((der(&name), lower_types(name.to_string())));
    // The types beyond the table.
    let name = NameBuilder::new(&mut scratch)
        .with_country("AU")
        .with_atv(oid::ID_AT_SERIAL_NUMBER, PrintableString::new("42").unwrap())
        .with_atv(oid::ID_AT_DN_QUALIFIER, PrintableString::new("dq").unwrap())
        .with_atv(oid::ID_AT_TITLE, UTF8String::new("Dr"))
        .with_atv(oid::ID_AT_SURNAME, UTF8String::new("Hook"))
        .with_atv(oid::ID_AT_GIVEN_NAME, UTF8String::new("David"))
        .with_atv(oid::ID_AT_INITIALS, UTF8String::new("DH"))
        .with_atv(oid::ID_AT_GENERATION_QUALIFIER, UTF8String::new("III"))
        .with_atv(oid::ID_AT_PSEUDONYM, UTF8String::new("nym"))
        .with_atv(oid::ID_EMAIL_ADDRESS, IA5String::new("a@example.org").unwrap())
        .finish()
        .unwrap();
    let ours = name.to_string();
    assert_eq!(
        ours,
        "emailAddress=a@example.org,pseudonym=nym,generationQualifier=III,initials=DH,\
         givenName=David,sn=Hook,title=Dr,dnQualifier=dq,serialNumber=42,C=AU"
    );
    let theirs = lower_types(ours)
        .replace("emailAddress=", "1.2.840.113549.1.9.1=")
        .replace("pseudonym=", "2.5.4.65=");
    names.push((der(&name), theirs));

    let to_hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/NameInterop.java");
    let printed = Command::new("java")
        .args(["-cp", &classpath, source, "RFC4519Style"])
        .args(names.iter().map(|(der, _)| to_hex(der)))
        .output()
        .expect("java");
    assert!(printed.status.success(), "{}", String::from_utf8_lossy(&printed.stderr));
    let printed = String::from_utf8(printed.stdout).unwrap();
    let theirs: Vec<&str> = printed.split('\n').collect();
    assert_eq!(theirs.len(), names.len() + 1);
    for (i, (_, expected)) in names.iter().enumerate() {
        assert_eq!(theirs[i], expected, "{i}");
    }
}

/// A relative distinguished name made with no attribute, which no encoding decodes to,
/// is not printed as nothing.
#[test]
fn an_rdn_with_no_attribute_is_the_marker() {
    use bouncycastle_pkix::asn1::{SequenceOf, SetOf};
    use bouncycastle_pkix::x509::RelativeDistinguishedName;
    let a = [utf8(oid::ID_AT_COMMON_NAME, "a")];
    let (full, empty) = (
        RelativeDistinguishedName(SetOf::from_slice(&a)),
        RelativeDistinguishedName(SetOf::from_slice(&[])),
    );
    let print =
        |rdns: &[RelativeDistinguishedName<'_>]| Name(SequenceOf::from_slice(rdns)).to_string();
    assert_eq!(print(&[full.clone(), empty.clone(), full.clone()]), "CN=a,<undecodable>,CN=a");
    assert_eq!(print(&[empty]), "<undecodable>");
}

/// The longest name, of [`MAX_RDNS`] relative distinguished names, prints, each once and
/// the last first, on a thread with a small stack, and one of more is not read.
#[test]
fn a_name_of_very_many_rdns_prints_in_bounded_stack() {
    const COUNT: usize = MAX_RDNS;
    let rdn = set(&[&cn_attribute("a")]);
    let mut content = rdn.repeat(COUNT - 1);
    content.extend_from_slice(&set(&[&cn_attribute("z")]));
    let name = |content: &[u8]| {
        let len = u16::try_from(content.len()).unwrap().to_be_bytes();
        [&[0x30, 0x82][..], &len, content].concat()
    };
    let longer = name(&[&rdn[..], &content].concat());
    let refused = decode_from_slice::<Name<'_>>(&longer, &Config::DER).unwrap_err();
    assert_eq!(*refused.kind(), ErrorKind::ConstraintViolated);
    let der = name(&content);
    let printed = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || decode_from_slice::<Name<'_>>(&der, &Config::DER).unwrap().to_string())
        .unwrap()
        .join()
        .unwrap();
    assert!(printed.starts_with("CN=z,CN=a,"));
    assert_eq!(printed.len(), 5 * COUNT - 1);
    assert_eq!(printed.matches("CN=a").count(), COUNT - 1);

    // A name put together from its parts is not held to the bound until it is written, and
    // prints the same way at any length.
    const MANY: usize = 100_000;
    let printed = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || {
            let attribute = |text| AttributeTypeAndValue {
                r#type: oid::ID_AT_COMMON_NAME,
                value: AttributeValue::UTF8String(UTF8String::new(text)),
            };
            let (a, z) = ([attribute("a")], [attribute("z")]);
            let rdn = |attributes| RelativeDistinguishedName(SetOf::from_slice(attributes));
            let mut rdns = vec![rdn(&a); MANY - 1];
            rdns.push(rdn(&z));
            Name(SequenceOf::from_slice(&rdns)).to_string()
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(printed.starts_with("CN=z,CN=a,"));
    assert_eq!(printed.len(), 5 * MANY - 1);
    assert_eq!(printed.matches("CN=a").count(), MANY - 1);
}
