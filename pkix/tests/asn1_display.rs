//! What the ASN.1 types print: the times as RFC 3339 timestamps with a space for the `T`,
//! an object identifier's `Debug` as its dotted form, and a tag in ASN.1 notation.

use bouncycastle_pkix::asn1::{Class, GeneralizedTime, OID, RelativeOID, Tag, UTCTime, oid};
use bouncycastle_pkix::x509::Time;

fn general(year: u16, nanos: u32) -> String {
    GeneralizedTime::new(year, 12, 14, 10, 30, 5, nanos).unwrap().to_string()
}

#[test]
fn a_generalized_time_is_an_rfc_3339_timestamp_with_a_space() {
    assert_eq!(general(2026, 0), "2026-12-14 10:30:05Z");
    // Every field keeps its width.
    let early = GeneralizedTime::new(1, 2, 3, 4, 5, 6, 0).unwrap();
    assert_eq!(early.to_string(), "0001-02-03 04:05:06Z");
    assert_eq!(
        GeneralizedTime::new(0, 1, 1, 0, 0, 0, 0).unwrap().to_string(),
        "0000-01-01 00:00:00Z"
    );
    let last = GeneralizedTime::new(9999, 12, 31, 23, 59, 59, 0).unwrap();
    assert_eq!(last.to_string(), "9999-12-31 23:59:59Z");
}

#[test]
fn a_fraction_is_printed_to_its_last_digit_that_is_not_zero() {
    assert_eq!(general(2026, 500_000_000), "2026-12-14 10:30:05.5Z");
    assert_eq!(general(2026, 250_000_000), "2026-12-14 10:30:05.25Z");
    assert_eq!(general(2026, 1), "2026-12-14 10:30:05.000000001Z");
    assert_eq!(general(2026, 999_999_999), "2026-12-14 10:30:05.999999999Z");
    assert_eq!(general(2026, 10), "2026-12-14 10:30:05.00000001Z");
    assert_eq!(general(2026, 50_000_000), "2026-12-14 10:30:05.05Z");
    assert_eq!(general(2026, 100_000_000), "2026-12-14 10:30:05.1Z");
}

#[test]
fn a_utc_time_prints_its_four_digit_year() {
    let first = UTCTime::new(1950, 1, 1, 0, 0, 0).unwrap();
    assert_eq!(first.to_string(), "1950-01-01 00:00:00Z");
    let last = UTCTime::new(2049, 12, 31, 23, 59, 59).unwrap();
    assert_eq!(last.to_string(), "2049-12-31 23:59:59Z");
    assert_eq!(UTCTime::new(2026, 12, 14, 10, 30, 5).unwrap().to_string(), "2026-12-14 10:30:05Z");
}

#[test]
fn an_x509_time_prints_as_the_time_it_holds() {
    let utc = Time::new(2049, 12, 31, 23, 59, 59).unwrap();
    assert!(matches!(utc, Time::UTCTime(_)));
    assert_eq!(utc.to_string(), "2049-12-31 23:59:59Z");
    let general = Time::new(2050, 1, 1, 0, 0, 0).unwrap();
    assert!(matches!(general, Time::GeneralTime(_)));
    assert_eq!(general.to_string(), "2050-01-01 00:00:00Z");
    assert_eq!(Time::no_well_defined_expiration().to_string(), "9999-12-31 23:59:59Z");
    let fraction =
        Time::GeneralTime(GeneralizedTime::new(2050, 1, 1, 0, 0, 0, 250_000_000).unwrap());
    assert_eq!(fraction.to_string(), "2050-01-01 00:00:00.25Z");
}

#[test]
fn an_oid_debugs_as_its_dotted_form() {
    assert_eq!(format!("{:?}", oid!("1.2.840.113549.1.1.11")), "OID(1.2.840.113549.1.1.11)");
    // The first octet holds the first two arcs: 0.x and 1.x with x below 40, 2.x with any x.
    for dotted in ["0.0", "0.39", "1.0", "1.39.5", "2.0", "2.39", "2.40", "2.999.3"] {
        let arcs: Vec<u128> = dotted.split('.').map(|arc| arc.parse().unwrap()).collect();
        let mut encoded = [0u8; 16];
        let oid = OID::from_arcs(&arcs, &mut encoded).unwrap();
        assert_eq!(format!("{oid:?}"), format!("OID({dotted})"));
    }
    // Arcs past 32 and 64 bits, and the largest the type holds under 2.
    let large = [2, 4_294_967_296, 18_446_744_073_709_551_616, u128::MAX - 80];
    let mut encoded = [0u8; 64];
    let oid = OID::from_arcs(&large, &mut encoded).unwrap();
    assert_eq!(
        format!("{oid:?}"),
        "OID(2.4294967296.18446744073709551616.340282366920938463463374607431768211375)"
    );
    // `{:#?}` is the same line, and a struct that holds one shows it so.
    assert_eq!(format!("{:#?}", oid!("2.5.4.3")), "OID(2.5.4.3)");
    assert_eq!(format!("{:?}", Some(oid!("2.5.4.3"))), "Some(OID(2.5.4.3))");
}

#[test]
fn a_relative_oid_debugs_as_its_dotted_form() {
    // 8571 is 0xC2 0x7B in base 128.
    let relative = RelativeOID::new(&[0xC2, 0x7B, 0x02]).unwrap();
    assert_eq!(format!("{relative:?}"), "RelativeOID(8571.2)");
    // No arc is split: 81 is 2.1 in an OID and one arc here.
    assert_eq!(format!("{:?}", RelativeOID::new(&[0x51]).unwrap()), "RelativeOID(81)");
    let wide = RelativeOID::new(&[0x90, 0x80, 0x80, 0x80, 0x00, 0x01]).unwrap();
    assert_eq!(format!("{wide:?}"), "RelativeOID(4294967296.1)");
}

#[test]
fn a_universal_tag_with_a_constant_prints_as_its_type() {
    let named = [
        (Tag::BOOLEAN, 1, "BOOLEAN"),
        (Tag::INTEGER, 2, "INTEGER"),
        (Tag::BIT_STRING, 3, "BIT STRING"),
        (Tag::OCTET_STRING, 4, "OCTET STRING"),
        (Tag::NULL, 5, "NULL"),
        (Tag::OBJECT_IDENTIFIER, 6, "OBJECT IDENTIFIER"),
        (Tag::ENUMERATED, 10, "ENUMERATED"),
        (Tag::UTF8_STRING, 12, "UTF8String"),
        (Tag::RELATIVE_OID, 13, "RELATIVE-OID"),
        (Tag::SEQUENCE, 16, "SEQUENCE"),
        (Tag::SET, 17, "SET"),
        (Tag::NUMERIC_STRING, 18, "NumericString"),
        (Tag::PRINTABLE_STRING, 19, "PrintableString"),
        (Tag::TELETEX_STRING, 20, "TeletexString"),
        (Tag::IA5_STRING, 22, "IA5String"),
        (Tag::UTC_TIME, 23, "UTCTime"),
        (Tag::GENERALIZED_TIME, 24, "GeneralizedTime"),
        (Tag::VISIBLE_STRING, 26, "VisibleString"),
        (Tag::UNIVERSAL_STRING, 28, "UniversalString"),
        (Tag::BMP_STRING, 30, "BMPString"),
    ];
    for (tag, number, name) in named {
        assert_eq!(tag, Tag::universal(number));
        assert_eq!(tag.to_string(), name);
    }
    // Every other universal number is written as a tag, end-of-contents among them.
    assert_eq!(Tag::EOC.to_string(), "[UNIVERSAL 0]");
    let named_numbers: Vec<u32> = named.iter().map(|(_, number, _)| *number).collect();
    for number in (0..=40).filter(|n| !named_numbers.contains(n)) {
        assert_eq!(Tag::universal(number).to_string(), format!("[UNIVERSAL {number}]"));
    }
    assert_eq!(Tag::universal(u32::MAX).to_string(), "[UNIVERSAL 4294967295]");
}

#[test]
fn a_tag_of_another_class_prints_as_the_notation_writes_it() {
    // 31 is the first number of the high-tag-number form.
    for number in [0, 1, 16, 30, 31, 127, 128, 16_384, u32::MAX] {
        assert_eq!(Tag::context(number).to_string(), format!("[{number}]"));
        let application = Tag { class: Class::Application, number };
        assert_eq!(application.to_string(), format!("[APPLICATION {number}]"));
        let private = Tag { class: Class::Private, number };
        assert_eq!(private.to_string(), format!("[PRIVATE {number}]"));
    }
    // `Debug` is the derived one.
    assert_eq!(format!("{:?}", Tag::context(3)), "Tag { class: ContextSpecific, number: 3 }");
}
