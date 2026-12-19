//! Building certificates from values and reading them back.
#![cfg(feature = "alloc")]

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    BitString, Config, ErrorKind, GeneralizedTime, Int, NamedBits, PrintableString, UTF8String,
    decode_from_slice, encode_to_vec,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AttributeTypeAndValue, AttributeValue, BasicConstraints, Certificate,
    Extensions, KeyUsage, Name, SubjectPublicKeyInfo, TBSCertificate, Time, Validity, Version, oid,
    sort_attributes,
};

fn attribute<'a>(id: bouncycastle_pkix::asn1::OID<'a>, text: &'a str) -> AttributeTypeAndValue<'a> {
    AttributeTypeAndValue { r#type: id, value: AttributeValue::UTF8String(UTF8String::new(text)) }
}

#[test]
fn a_v3_certificate_round_trips_with_every_field() {
    let c = [AttributeTypeAndValue {
        r#type: oid::ID_AT_COUNTRY_NAME,
        value: AttributeValue::PrintableString(PrintableString::new("AU").unwrap()),
    }];
    let o = [attribute(oid::ID_AT_ORGANIZATION_NAME, "Example Pty Ltd")];
    let cn = [attribute(oid::ID_AT_COMMON_NAME, "Example Root CA")];
    let mut issuer_scratch = [0u8; 128];
    let issuer = Name::from_rdns(&[&c, &o, &cn], &mut issuer_scratch).unwrap();
    assert_eq!(issuer.len(), 3);
    let leaf_cn = [attribute(oid::ID_AT_COMMON_NAME, "example.com")];
    let mut subject_scratch = [0u8; 64];
    let subject = Name::from_rdns(&[&leaf_cn], &mut subject_scratch).unwrap();

    let mut bc_scratch = [0u8; 16];
    let mut ku_bits = [0u8; 2];
    let mut ku_scratch = [0u8; 16];
    let extensions = [
        BasicConstraints::end_entity().to_extension(false, &mut bc_scratch).unwrap(),
        KeyUsage::from_bits(KeyUsage::digitalSignature, &mut ku_bits)
            .unwrap()
            .to_extension(true, &mut ku_scratch)
            .unwrap(),
    ];
    let mut ext_scratch = [0u8; 64];
    let extensions = Extensions::from_slice(&extensions, &mut ext_scratch).unwrap();
    assert_eq!(extensions.len(), 2);

    let algorithm = AlgorithmIdentifier::new(oid::ID_AT_PSEUDONYM);
    let key = [0x04u8; 65];
    let tbs = TBSCertificate {
        version: Version::V3,
        serial_number: Int::new(&[0x7F, 0xFF]).unwrap(),
        signature: algorithm.clone(),
        issuer: issuer.clone(),
        validity: Validity {
            not_before: Time::new(2026, 11, 15, 1, 2, 3).unwrap(),
            not_after: Time::new(2051, 11, 15, 1, 2, 3).unwrap(),
        },
        subject: subject.clone(),
        subject_public_key_info: SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier::new(oid::ID_AT_TITLE),
            subject_public_key: BitString::new(0, &key).unwrap(),
        },
        issuer_unique_id: Some(BitString::new(4, &[0xA0]).unwrap()),
        subject_unique_id: Some(BitString::new(0, &[0x01, 0x02]).unwrap()),
        extensions: Some(extensions),
    };
    assert!(tbs.serial_number_is_conforming());
    let mut tbs_der = [0u8; 512];
    let tbs_len = tbs.encode_out(&mut tbs_der).unwrap();
    assert_eq!(tbs_len, tbs.encoded_len().unwrap());

    let signature = [0x5Au8; 48];
    let cert = Certificate::new(tbs.clone(), algorithm, BitString::new(0, &signature).unwrap());
    assert!(cert.tbs_raw().is_empty());
    let mut der = [0u8; 1024];
    let len = cert.encode_out(&mut der).unwrap();
    assert_eq!(len, cert.encoded_len().unwrap());

    let decoded = Certificate::from_der(&der[..len]).unwrap();
    assert_eq!(decoded.tbs_raw(), &tbs_der[..tbs_len]);
    assert_eq!(*decoded.tbs(), tbs);
    assert_eq!(decoded.signature_value.data(), &signature);
    assert_eq!(decoded.tbs().issuer, issuer);
    assert_eq!(decoded.tbs().subject, subject);
    assert_ne!(decoded.tbs().issuer, decoded.tbs().subject);
    assert!(matches!(decoded.tbs().validity.not_before, Time::UTCTime(_)));
    assert!(matches!(decoded.tbs().validity.not_after, Time::GeneralTime(_)));
    let names: Vec<String> = decoded
        .tbs()
        .issuer
        .iter()
        .map(|rdn| rdn.unwrap().iter().next().unwrap().unwrap().value.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["AU", "Example Pty Ltd", "Example Root CA"]);

    // Re-encoding the decoded value gives the input back.
    let mut again = [0u8; 1024];
    let again_len = decoded.encode_out(&mut again).unwrap();
    assert_eq!(&again[..again_len], &der[..len]);
    // A short buffer fails without writing past it.
    let mut short = [0u8; 100];
    assert!(matches!(decoded.encode_out(&mut short), Err(PKIXError::ASN1(_))));
}

#[test]
fn the_constructor_gives_v1_and_extensions_make_it_v3() {
    let cn = [attribute(oid::ID_AT_COMMON_NAME, "Example Root CA")];
    let mut name_scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let algorithm = AlgorithmIdentifier::new(oid::ID_AT_PSEUDONYM);
    let validity = Validity {
        not_before: Time::new(2026, 11, 15, 1, 2, 3).unwrap(),
        not_after: Time::new(2036, 11, 15, 1, 2, 3).unwrap(),
    };
    let spki = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::new(oid::ID_AT_TITLE),
        subject_public_key: BitString::new(0, &[0x04; 65]).unwrap(),
    };
    let serial = Int::new(&[0x01]).unwrap();

    let basic = TBSCertificate::new(
        serial.clone(),
        algorithm.clone(),
        name.clone(),
        validity.clone(),
        name.clone(),
        spki.clone(),
    );
    assert_eq!(
        basic,
        TBSCertificate {
            version: Version::V1,
            serial_number: serial.clone(),
            signature: algorithm.clone(),
            issuer: name.clone(),
            validity: validity.clone(),
            subject: name.clone(),
            subject_public_key_info: spki.clone(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        }
    );
    // The version, being the default, and the three optional fields are not encoded: the
    // content starts with the serial number.
    let mut der = [0u8; 256];
    let len = basic.encode_out(&mut der).unwrap();
    assert_eq!(&der[..2], &[0x30, 0x81]);
    assert_eq!(&der[3..6], &[0x02, 0x01, 0x01]);

    let mut bc_scratch = [0u8; 16];
    let extensions = [BasicConstraints::ca().to_extension(true, &mut bc_scratch).unwrap()];
    let mut ext_scratch = [0u8; 32];
    let extensions = Extensions::from_slice(&extensions, &mut ext_scratch).unwrap();
    let v3 = basic.clone().with_extensions(extensions.clone());
    assert_eq!(v3, TBSCertificate { version: Version::V3, extensions: Some(extensions), ..basic });
    let mut v3_der = [0u8; 256];
    let v3_len = v3.encode_out(&mut v3_der).unwrap();
    assert!(v3_len > len);

    let signature = BitString::new(0, &[0x5A; 48]).unwrap();
    let cert = Certificate::new(v3.clone(), algorithm, signature);
    let mut cert_der = [0u8; 512];
    let cert_len = cert.encode_out(&mut cert_der).unwrap();
    assert_eq!(*Certificate::from_der(&cert_der[..cert_len]).unwrap().tbs(), v3);
}

#[test]
fn a_multi_attribute_rdn_is_sorted_then_accepted() {
    let mut attributes = [
        attribute(oid::ID_AT_ORGANIZATION_NAME, "Organisation"),
        attribute(oid::ID_AT_COMMON_NAME, "N"),
    ];
    let mut name_scratch = [0u8; 64];
    // Out of DER order (the longer encoding first): refused.
    let unsorted = Name::from_rdns(&[&attributes], &mut name_scratch);
    assert!(matches!(unsorted, Err(PKIXError::ASN1(_))));
    let mut sort_scratch = [0u8; 64];
    sort_attributes(&mut attributes, &mut sort_scratch).unwrap();
    let name = Name::from_rdns(&[&attributes], &mut name_scratch).unwrap();
    let rdn = name.iter().next().unwrap().unwrap();
    assert_eq!(rdn.len(), 2);
    let texts: Vec<&str> = rdn.iter().map(|a| a.unwrap().value.as_str().unwrap()).collect();
    // DER SET OF order is by encoding, so the shorter attribute comes first.
    assert_eq!(texts, ["N", "Organisation"]);
    // Scratch too small for the sort.
    let mut tiny = [0u8; 4];
    assert!(sort_attributes(&mut attributes, &mut tiny).is_err());
}

#[test]
fn an_empty_name_encodes_and_decodes() {
    let mut scratch = [0u8; 8];
    let name = Name::from_rdns(&[], &mut scratch).unwrap();
    assert!(name.is_empty());
    assert_eq!(name.len(), 0);
    assert_eq!(&scratch[..2], &[0x30, 0x00]);
}

#[test]
fn key_usage_masks_round_trip_in_shortest_der() {
    // The constants are the bits as encoded, which are Bouncy Castle Java's values: named
    // bit i is 0x80 >> i of the first octet, and named bit 8 the top of the second.
    let named = [
        KeyUsage::digitalSignature,
        KeyUsage::nonRepudiation,
        KeyUsage::keyEncipherment,
        KeyUsage::dataEncipherment,
        KeyUsage::keyAgreement,
        KeyUsage::keyCertSign,
        KeyUsage::cRLSign,
        KeyUsage::encipherOnly,
        KeyUsage::decipherOnly,
    ];
    assert_eq!(named, [0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01, 0x8000]);
    assert_eq!(named.iter().fold(0, |all, bit| all | bit), KeyUsage::ALL);

    // "at least one of the bits MUST be set to 1": none is refused, made or read.
    assert!(matches!(KeyUsage::from_bits(0, &mut [0u8; 2]), Err(PKIXError::InvalidForCreation(_))));
    for empty in [&[0x03, 0x01, 0x00][..], &[0x03, 0x02, 0x07, 0x00]] {
        let read = decode_from_slice::<KeyUsage<'_>>(empty, &Config::BER);
        assert_eq!(read.unwrap_err().kind(), &ErrorKind::ConstraintViolated);
    }
    let one: KeyUsage<'_> = decode_from_slice(&[0x03, 0x02, 0x07, 0x80], &Config::DER).unwrap();
    assert_eq!(encode_to_vec(&one).unwrap(), [0x03, 0x02, 0x07, 0x80]);
    let none = KeyUsage(NamedBits::new(0, &[]).unwrap());
    assert_eq!(encode_to_vec(&none).unwrap_err().kind(), &ErrorKind::ConstraintViolated);

    for selection in 1..(1u16 << named.len()) {
        let mask = (0..named.len())
            .filter(|i| selection & (1 << i) != 0)
            .fold(0, |mask, i| mask | named[i]);
        let mut bits = [0u8; 2];
        let ku = KeyUsage::from_bits(mask, &mut bits).unwrap();
        assert_eq!(ku.bits(), mask, "{mask:#x}");
        for bit in named {
            assert_eq!(ku.has(bit), mask & bit != 0);
        }
        assert!(ku.has(mask));
        assert_eq!(ku.has(KeyUsage::ALL), mask == KeyUsage::ALL);
        let mut scratch = [0u8; 16];
        let extension = ku.to_extension(true, &mut scratch).unwrap();
        assert_eq!(extension.extn_id, oid::ID_CE_KEY_USAGE);
        assert!(extension.critical);
        let back: KeyUsage<'_> = extension.value().unwrap();
        assert_eq!(back, ku);
        // DER: no trailing zero bits, so the content is the octets as the mask has them, up
        // to the last asserted bit.
        let [first, second] = mask.to_le_bytes();
        let (expected, unused): (&[u8], u32) = match (first, second) {
            (_, 0) => (&[first], first.trailing_zeros()),
            _ => (&[first, second], 7),
        };
        let encoded = back.0.as_bit_string();
        assert_eq!((encoded.data(), u32::from(encoded.unused_bits())), (expected, unused));
    }
    // digitalSignature alone is the BIT STRING 03 02 07 80, as OpenSSL writes it.
    let mut bits = [0u8; 2];
    let ku = KeyUsage::from_bits(KeyUsage::digitalSignature, &mut bits).unwrap();
    let mut scratch = [0u8; 16];
    let extension = ku.to_extension(true, &mut scratch).unwrap();
    assert_eq!(extension.extn_value.as_bytes(), &[0x03, 0x02, 0x07, 0x80]);

    // A bit that is no named bit is refused.
    for stray in [0x0100u16, 0x4000, 0x7F00] {
        let mut bits = [0u8; 2];
        assert!(matches!(
            KeyUsage::from_bits(stray | KeyUsage::keyCertSign, &mut bits),
            Err(PKIXError::InvalidForCreation(_))
        ));
    }
}

#[test]
fn basic_constraints_round_trip() {
    for (bc, ca, path_len) in [
        (BasicConstraints::end_entity(), false, None),
        (BasicConstraints::ca(), true, None),
        (BasicConstraints::ca_with_path_len(0), true, Some(0)),
        (BasicConstraints::ca_with_path_len(300), true, Some(300)),
    ] {
        assert_eq!((bc.is_ca(), bc.path_len_constraint()), (ca, path_len));
        let mut scratch = [0u8; 16];
        let extension = bc.to_extension(true, &mut scratch).unwrap();
        assert_eq!(extension.extn_id, oid::ID_CE_BASIC_CONSTRAINTS);
        let back: BasicConstraints = extension.value().unwrap();
        assert_eq!(back, bc);
    }
    // `cA FALSE` is the DEFAULT and is not encoded: the value is an empty SEQUENCE.
    let mut scratch = [0u8; 16];
    let ext = BasicConstraints::end_entity().to_extension(false, &mut scratch).unwrap();
    assert_eq!(ext.extn_value.as_bytes(), &[0x30, 0x00]);
}

#[test]
fn times_take_the_form_the_year_requires() {
    assert!(matches!(Time::new(1950, 1, 1, 0, 0, 0).unwrap(), Time::UTCTime(_)));
    assert!(matches!(Time::new(2049, 12, 31, 23, 59, 59).unwrap(), Time::UTCTime(_)));
    assert!(matches!(Time::new(2050, 1, 1, 0, 0, 0).unwrap(), Time::GeneralTime(_)));
    assert!(matches!(Time::new(1949, 12, 31, 0, 0, 0).unwrap(), Time::GeneralTime(_)));
    assert_eq!(Time::new(2000, 2, 29, 1, 2, 3).unwrap().fields(), (2000, 2, 29, 1, 2, 3));
    assert_eq!(Time::new(2026, 6, 7, 8, 9, 10).unwrap().year(), 2026);
    for bad in [
        (2026, 2, 30, 0, 0, 0),
        (2026, 13, 1, 0, 0, 0),
        (2026, 1, 1, 24, 0, 0),
        (2026, 1, 0, 0, 0, 0),
        // Wider than the field's digits in the encoding.
        (10000, 1, 1, 0, 0, 0),
        (12026, 1, 15, 0, 0, 0),
        (u16::MAX, 12, 31, 23, 59, 59),
        (2026, 101, 1, 0, 0, 0),
        (2026, 1, 101, 0, 0, 0),
        (2026, 1, 1, 100, 0, 0),
        (2026, 1, 1, 0, 112, 0),
        (2026, 1, 1, 0, 0, 159),
        (2050, 1, 101, 0, 0, 0),
        (1950, 201, 1, 0, 0, 0),
    ] {
        assert!(matches!(
            Time::new(bad.0, bad.1, bad.2, bad.3, bad.4, bad.5),
            Err(PKIXError::InvalidForCreation(_))
        ));
    }
    let forever = Time::no_well_defined_expiration();
    assert_eq!(forever.fields(), (9999, 12, 31, 23, 59, 59));
    assert!(matches!(forever, Time::GeneralTime(_)));

    // "GeneralizedTime values MUST NOT include fractional seconds": refused, read or
    // written, where the same time to the second is not.
    let whole = [&[0x18, 0x0F][..], b"20500101000000Z"].concat();
    let read: Time = decode_from_slice(&whole, &Config::DER).unwrap();
    assert_eq!(encode_to_vec(&read).unwrap(), whole);
    let fraction = [&[0x18, 0x11][..], b"20500101000000.5Z"].concat();
    let refused = decode_from_slice::<Time>(&fraction, &Config::DER).unwrap_err();
    assert_eq!(refused.kind(), &ErrorKind::ConstraintViolated);
    let made = Time::GeneralTime(GeneralizedTime::new(2050, 1, 1, 0, 0, 0, 500_000_000).unwrap());
    assert_eq!(encode_to_vec(&made).unwrap_err().kind(), &ErrorKind::ConstraintViolated);
}

/// A relative distinguished name has at most [`MAX_RDN_ATTRIBUTES`] and a name at most
/// [`MAX_RDNS`] of them: more are not written, and are not read.
#[test]
fn a_name_and_its_relative_distinguished_names_are_bounded() {
    use bouncycastle_pkix::asn1::{Config, ErrorKind, decode_from_slice};
    use bouncycastle_pkix::x509::{
        MAX_RDN_ATTRIBUTES, MAX_RDNS, NameBuilder, RelativeDistinguishedName,
    };

    assert_eq!(MAX_RDN_ATTRIBUTES, 16);
    let texts: Vec<String> = (0..17).map(|i| format!("unit {i:02}")).collect();
    let units: Vec<_> =
        texts.iter().map(|t| attribute(oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, t)).collect();
    let mut scratch = vec![0u8; 1024];
    let name = Name::from_rdns(&[&units[..16]], &mut scratch).unwrap();
    assert_eq!(name.iter().next().unwrap().unwrap().len(), 16);
    let mut built = Vec::new();
    assert!(NameBuilder::new_vec_backed(&mut built).with_rdns(&units[..16]).finish().is_ok());

    let mut built = Vec::new();
    assert!(matches!(
        NameBuilder::new_vec_backed(&mut built).with_rdns(&units).finish(),
        Err(PKIXError::InvalidForCreation(_))
    ));
    let mut scratch = vec![0u8; 1024];
    let Err(PKIXError::ASN1(error)) = Name::from_rdns(&[&units], &mut scratch) else {
        panic!("seventeen attributes")
    };
    assert_eq!(*error.kind(), ErrorKind::ConstraintViolated);

    // As read.
    let name_of = |count: usize| {
        let attributes: Vec<u8> = (0..count)
            .flat_map(|i| {
                let text = format!("unit {i:02}");
                [&[0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x07][..], text.as_bytes()]
                    .concat()
            })
            .collect();
        let length = |n: usize| [0x82, (n >> 8) as u8, n as u8];
        let set = [&[0x31][..], &length(attributes.len()), &attributes].concat();
        [&[0x30][..], &length(set.len()), &set].concat()
    };
    let read = |der: &[u8]| decode_from_slice::<Name<'_>>(der, &Config::DER).map(drop);
    assert_eq!(read(&name_of(16)), Ok(()));
    assert_eq!(read(&name_of(17)).unwrap_err().kind(), &ErrorKind::ConstraintViolated);

    // A relative distinguished name on its own, and one behind another that does not
    // read, which a name leaves to surface: neither is handed out with seventeen.
    let rdn_of = |count: usize| name_of(count)[4..].to_vec();
    let bare = |der: &[u8]| {
        decode_from_slice::<RelativeDistinguishedName<'_>>(der, &Config::DER).map(|rdn| rdn.len())
    };
    assert_eq!(bare(&rdn_of(16)), Ok(16));
    assert_eq!(bare(&rdn_of(17)).unwrap_err().kind(), &ErrorKind::ConstraintViolated);
    let content = [&[0x30, 0x00][..], &rdn_of(17)].concat();
    let behind = [&[0x30, 0x82, (content.len() >> 8) as u8, content.len() as u8][..], &content];
    let behind = behind.concat();
    let name = decode_from_slice::<Name<'_>>(&behind, &Config::DER).unwrap();
    assert!(name.iter().all(|rdn| rdn.is_err()));

    // And a name at most `MAX_RDNS` of them.
    assert_eq!(MAX_RDNS, 32);
    let unit = [attribute(oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, "unit")];
    let mut scratch = vec![0u8; 1024];
    assert_eq!(Name::from_rdns(&[&unit[..]; 32], &mut scratch).unwrap().len(), 32);
    let Err(PKIXError::ASN1(error)) = Name::from_rdns(&[&unit[..]; 33], &mut scratch) else {
        panic!("thirty-three relative distinguished names")
    };
    assert_eq!(*error.kind(), ErrorKind::ConstraintViolated);
    for (count, fits) in [(32usize, true), (33, false)] {
        let mut scratch = Vec::new();
        let built = (0..count)
            .fold(NameBuilder::new_vec_backed(&mut scratch), |name, _| {
                name.with_organizational_unit("unit")
            })
            .finish();
        assert_eq!(built.is_ok(), fits, "{count}");
        assert!(fits || matches!(built, Err(PKIXError::ASN1(_))));
    }
}

/// A count of seconds from 1970 is the calendar time it is, across leap days, the century
/// that has none, the change of form at 2050 and to the last second a `Time` has.
#[test]
fn a_time_is_made_from_unix_seconds() {
    for (seconds, fields) in [
        (0u64, (1970u16, 1u8, 1u8, 0u8, 0u8, 0u8)),
        (951_782_399, (2000, 2, 28, 23, 59, 59)),
        (951_782_400, (2000, 2, 29, 0, 0, 0)),
        (1_582_934_400, (2020, 2, 29, 0, 0, 0)),
        (1_709_251_199, (2024, 2, 29, 23, 59, 59)),
        (2_524_607_999, (2049, 12, 31, 23, 59, 59)),
        (2_524_608_000, (2050, 1, 1, 0, 0, 0)),
        (4_102_444_800, (2100, 1, 1, 0, 0, 0)),
        (253_402_300_799, (9999, 12, 31, 23, 59, 59)),
    ] {
        let time = Time::from_unix_seconds(seconds).unwrap();
        assert_eq!(time.fields(), fields, "{seconds}");
        let (year, month, day, hour, minute, second) = fields;
        assert_eq!(time, Time::new(year, month, day, hour, minute, second).unwrap());
        assert_eq!(time.to_unix_seconds(), i64::try_from(seconds).unwrap());
    }
    assert!(matches!(Time::from_unix_seconds(2_524_607_999).unwrap(), Time::UTCTime(_)));
    assert!(matches!(Time::from_unix_seconds(2_524_608_000).unwrap(), Time::GeneralTime(_)));
    // Before 1970 the count is negative, and a UTCTime's and a GeneralizedTime's agree.
    assert_eq!(Time::new(1969, 12, 31, 23, 59, 59).unwrap().to_unix_seconds(), -1);
    assert_eq!(Time::new(1950, 1, 1, 0, 0, 0).unwrap().to_unix_seconds(), -631_152_000);
    assert_eq!(Time::new(1949, 12, 31, 23, 59, 59).unwrap().to_unix_seconds(), -631_152_001);
    assert_eq!(Time::new(1900, 3, 1, 0, 0, 0).unwrap().to_unix_seconds(), -2_203_891_200);
    for past in [253_402_300_800, u64::MAX / 2, u64::MAX] {
        assert!(matches!(Time::from_unix_seconds(past), Err(PKIXError::InvalidForCreation(_))));
    }
}
