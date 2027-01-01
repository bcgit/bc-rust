//! `write_der_form`: the DER form of a BER value, written without a buffer.

use bouncycastle_pkix::asn1::{
    Any, Config, ErrorKind, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ, definite_len, definite_out,
    is_der_form, write_der_form,
};

fn der_form(ber: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    let (mut out, mut pieces) = (Vec::new(), 0);
    let result = write_der_form(ber, &Config::BER, &mut |piece| {
        pieces += 1;
        out.extend_from_slice(piece);
    });
    match result {
        Ok(()) => Ok(out),
        Err(e) => {
            assert_eq!(pieces, 0, "nothing is written before an error");
            Err(e.kind().clone())
        }
    }
}

#[test]
fn lengths_strings_and_booleans_take_their_der_form() {
    // SEQUENCE (indefinite) { INTEGER 5 (long-form length), BOOLEAN 01, OCTET STRING in
    // nested segments "abc", BIT STRING in segments A5 F8 with 3 unused, [0] (indefinite)
    // { NULL }, SET { BOOLEAN 00 } }
    let ber = [
        0x30, 0x80, 0x02, 0x81, 0x01, 0x05, 0x01, 0x01, 0x01, 0x24, 0x80, 0x04, 0x02, b'a', b'b',
        0x24, 0x03, 0x04, 0x01, b'c', 0x00, 0x00, 0x23, 0x08, 0x03, 0x02, 0x00, 0xA5, 0x03, 0x02,
        0x03, 0xF8, 0xA0, 0x80, 0x05, 0x00, 0x00, 0x00, 0x31, 0x03, 0x01, 0x01, 0x00, 0x00, 0x00,
    ];
    let der = [
        0x30, 0x19, 0x02, 0x01, 0x05, 0x01, 0x01, 0xFF, 0x04, 0x03, b'a', b'b', b'c', 0x03, 0x03,
        0x03, 0xA5, 0xF8, 0xA0, 0x02, 0x05, 0x00, 0x31, 0x03, 0x01, 0x01, 0x00,
    ];
    assert!(!is_der_form(&ber, &Config::BER));
    assert_eq!(der_form(&ber).unwrap(), der);
    // What is in the form already is written as it is.
    assert!(is_der_form(&der, &Config::BER));
    assert_eq!(der_form(&der).unwrap(), der);
    // Each difference alone is seen.
    assert!(!is_der_form(&[0x30, 0x80, 0x00, 0x00], &Config::BER));
    assert!(!is_der_form(&[0x04, 0x81, 0x01, 0x07], &Config::BER));
    assert!(!is_der_form(&[0x24, 0x03, 0x04, 0x01, 0x07], &Config::BER));
    assert!(!is_der_form(&[0x01, 0x01, 0x01], &Config::BER));
    assert!(is_der_form(&[0x01, 0x01, 0xFF], &Config::BER));
    // A BIT STRING of no segments, and one of one empty segment.
    assert_eq!(der_form(&[0x23, 0x00]).unwrap(), [0x03, 0x01, 0x00]);
    assert_eq!(der_form(&[0x23, 0x03, 0x03, 0x01, 0x00]).unwrap(), [0x03, 0x01, 0x00]);
    // A string under a tag that is not universal keeps its form: its type is not known.
    let tagged = [0xA0, 0x80, 0x04, 0x01, 0x07, 0x00, 0x00];
    assert_eq!(der_form(&tagged).unwrap(), [0xA0, 0x03, 0x04, 0x01, 0x07]);
    // A long value keeps its long length.
    let long = [&[0x04, 0x83, 0x00, 0x01, 0x00][..], &[7u8; 256]].concat();
    assert_eq!(der_form(&long).unwrap()[..4], [0x04, 0x82, 0x01, 0x00]);
}

#[test]
fn what_is_refused() {
    assert_eq!(der_form(&[0x05, 0x00, 0x00]), Err(ErrorKind::TrailingData));
    assert_eq!(der_form(&[0x30, 0x80, 0x05, 0x00]), Err(ErrorKind::Truncated));
    assert_eq!(der_form(&[]), Err(ErrorKind::Truncated));
    // A segment of another type.
    assert!(der_form(&[0x24, 0x02, 0x05, 0x00]).is_err());
    let nested = |levels: usize| {
        let mut ber = vec![0x05, 0x00];
        for _ in 0..levels {
            ber = [&[0x30, ber.len() as u8][..], &ber].concat();
        }
        ber
    };
    assert!(der_form(&nested(31)).is_ok());
    assert_eq!(der_form(&nested(32)), Err(ErrorKind::DepthExceeded));
}

/// For values with no BOOLEAN, the form is what `definite_out` writes into a buffer.
#[test]
fn it_agrees_with_the_buffered_form() {
    let mut ber: Vec<u8> = Vec::new();
    for _ in 0..10 {
        ber.extend([0x30, 0x80]);
    }
    ber.extend([0x24, 0x80]);
    for i in 0..40u8 {
        ber.extend([0x04, 0x82, 0x01, 0x00]);
        ber.extend(std::iter::repeat_n(i, 256));
    }
    ber.extend([0x00, 0x00, 0x23, 0x80, 0x03, 0x03, 0x00, 1, 2, 0x03, 0x02, 0x04, 0xF0, 0, 0]);
    ber.extend(std::iter::repeat_n(0, 2 * 10));
    let mut out = vec![0u8; definite_len(ber.len())];
    let len =
        definite_out(&ber, &mut out, &Config::BER, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ).unwrap();
    assert_eq!(der_form(&ber).unwrap(), out[..len]);
    assert!(is_der_form(&out[..len], &Config::BER));
}

#[test]
fn the_members_of_a_set_are_put_in_order() {
    // By their DER forms: NULL after INTEGER, however they are encoded.
    let ber = [0x31, 0x80, 0x05, 0x00, 0x02, 0x81, 0x01, 0x01, 0, 0];
    assert_eq!(der_form(&ber).unwrap(), [0x31, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00]);
    // Equal members stay, a shorter one that is a prefix goes first, and a set in a
    // member is put in order before the member is placed.
    let ber = [
        0x31, 0x1B, // SET
        0x04, 0x02, 0x01, 0x02, // OCTET STRING 01 02
        0x31, 0x06, 0x02, 0x01, 0x09, 0x02, 0x01, 0x03, // SET { 9, 3 }
        0x04, 0x01, 0x01, // OCTET STRING 01
        0x31, 0x06, 0x02, 0x01, 0x04, 0x02, 0x01, 0x08, // SET { 4, 8 }
        0x04, 0x02, 0x01, 0x02, // OCTET STRING 01 02
    ];
    let der = [
        0x31, 0x1B, //
        0x04, 0x01, 0x01, //
        0x04, 0x02, 0x01, 0x02, //
        0x04, 0x02, 0x01, 0x02, //
        0x31, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x09, //
        0x31, 0x06, 0x02, 0x01, 0x04, 0x02, 0x01, 0x08, //
    ];
    assert!(!is_der_form(&ber, &Config::BER));
    assert_eq!(der_form(&ber).unwrap(), der);
    assert!(is_der_form(&der, &Config::BER));
    assert_eq!(der_form(&der).unwrap(), der);
    // Members longer than the window compared through, differing in their last octet.
    let member = |last: u8| [&[0x04, 0x81, 0xC8][..], &[7u8; 199], &[last]].concat();
    let ber = [&[0x31, 0x82, 0x02, 0x61][..], &member(3), &member(1), &member(2)].concat();
    let der = [&[0x31, 0x82, 0x02, 0x61][..], &member(1), &member(2), &member(3)].concat();
    assert_eq!(der_form(&ber).unwrap(), der);
    // A SET under a tag that is not its own is not known to be one.
    let tagged = [0xA0, 0x05, 0x05, 0x00, 0x02, 0x01, 0x01];
    assert_eq!(der_form(&tagged).unwrap(), tagged);
}

/// Sets in sets out of order at every level ask for more work than a value is allowed.
#[test]
fn the_work_of_ordering_is_bounded() {
    // SET { SET { ... { 2, 1 } ..., 0 }, 0 }: each level's first member is the greater.
    let mut ber = vec![0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
    for _ in 0..24 {
        let len = ber.len() + 3;
        let header = if len < 128 { vec![0x31, len as u8] } else { vec![0x31, 0x81, len as u8] };
        ber = [&header[..], &ber, &[0x02, 0x01, 0x00]].concat();
    }
    assert_eq!(der_form(&ber), Err(ErrorKind::CapacityExceeded));
    // A few levels of the same are within it.
    let mut ber = vec![0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
    for _ in 0..2 {
        let len = ber.len() + 3;
        ber = [&[0x31, len as u8][..], &ber, &[0x02, 0x01, 0x00]].concat();
    }
    let der = der_form(&ber).unwrap();
    assert_eq!(der[..5], [0x31, 0x10, 0x02, 0x01, 0x00]);
    assert!(is_der_form(&der, &Config::BER));
}

/// The relative distinguished names of bc-java's `X500NameTest` sort tests: two attributes
/// written in either order come out in the one DER has, the shorter encoding first, and
/// three that are equal stay three.
/// The segments of a string are work as values are: a set of strings in many empty
/// segments, out of order, is not put in order for nothing.
#[test]
fn the_segments_of_a_string_are_counted() {
    let (members, segments) = (700usize, 11usize);
    let empty = [0x04, 0x00].repeat(segments);
    let first = [&[0x24, (empty.len() + 3) as u8][..], &empty, &[0x04, 0x01, 0x01]].concat();
    let other = [&[0x24, empty.len() as u8][..], &empty].concat();
    let contents = [first, other.repeat(members)].concat();
    let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
    let ber = [&[0x31, 0x82, len[0], len[1]][..], &contents].concat();
    assert_eq!(der_form(&ber), Err(ErrorKind::CapacityExceeded));
    // A few of them are put in order.
    let ber = [&[0x31, 0x1E][..], &[0x24, 0x04, 0x04, 0x02, 0x01, 0x01], &other].concat();
    assert_eq!(ber.len(), 32);
    assert_eq!(der_form(&ber).unwrap(), [0x31, 0x06, 0x04, 0x00, 0x04, 0x02, 0x01, 0x01]);
}

/// What a value holds is not judged: a string outside its alphabet, an INTEGER with an
/// octet too many and a BOOLEAN of two octets are DER in form and written as they are.
#[test]
fn what_values_hold_is_not_judged() {
    let values: [&[u8]; 6] = [
        &[0x13, 0x01, b'*'],
        &[0x16, 0x01, 0xE9],
        &[0x0C, 0x01, 0xFF],
        &[0x02, 0x02, 0x00, 0x01],
        &[0x06, 0x02, 0x80, 0x01],
        &[0x30, 0x04, 0x01, 0x02, 0x00, 0x00],
    ];
    for value in values {
        assert!(is_der_form(value, &Config::BER), "{value:02x?}");
        assert_eq!(der_form(value).unwrap(), value);
    }
    // A BOOLEAN that is true as other than FF is not in the form.
    assert!(!is_der_form(&[0x30, 0x03, 0x01, 0x01, 0x01], &Config::BER));
}

/// The members of a SET are in the order of their tags (X.690 10.3), whether an encoding
/// is constructed being no part of its tag.
#[test]
fn a_set_of_different_types_is_ordered_by_tag() {
    let sets: [&[u8]; 2] = [
        &[0x31, 0x06, 0x30, 0x00, 0x13, 0x02, 0x41, 0x42],
        &[0x31, 0x07, 0xA0, 0x02, 0x05, 0x00, 0x81, 0x01, 0x07],
    ];
    for set in sets {
        assert!(is_der_form(set, &Config::BER), "{set:02x?}");
        assert_eq!(der_form(set).unwrap(), set);
    }
    let unsorted = [0x31, 0x08, 0x30, 0x00, 0x13, 0x02, 0x41, 0x42, 0x04, 0x00];
    assert!(!is_der_form(&unsorted, &Config::BER));
    let by_tag = [0x31, 0x08, 0x04, 0x00, 0x30, 0x00, 0x13, 0x02, 0x41, 0x42];
    assert_eq!(der_form(&unsorted).unwrap(), by_tag);
}

/// A SET OF whose members differ in form has two orders, by tag and by octets alone, the
/// second being the one a DER reader holds it to: one in either is in the DER form, and is
/// left as it is inside a value that is not.
#[test]
fn a_set_in_the_order_of_its_octets_is_left_in_it() {
    use bouncycastle_pkix::asn1::{Any, SetOf, decode_from_slice};
    // A PrintableString and a SEQUENCE; a uniformResourceIdentifier and a directoryName.
    let sets: [&[u8]; 2] = [
        &[0x31, 0x05, 0x13, 0x01, 0x41, 0x30, 0x00],
        &[0x31, 0x07, 0x86, 0x01, 0x41, 0xA4, 0x02, 0x30, 0x00],
    ];
    for set in sets {
        decode_from_slice::<SetOf<'_, Any<'_>>>(set, &Config::DER).unwrap();
        assert!(is_der_form(set, &Config::BER), "{set:02x?}");
        assert_eq!(der_form(set).unwrap(), set);
        // In a SEQUENCE of indefinite length.
        let ber = [&[0x30, 0x80][..], set, &[0, 0]].concat();
        let der = [&[0x30, u8::try_from(set.len()).unwrap()][..], set].concat();
        assert_eq!(der_form(&ber).unwrap(), der);
    }
    // A segmented string is ordered as the primitive one it is written as.
    let segmented = [0x31, 0x08, 0x13, 0x01, 0x41, 0x24, 0x03, 0x04, 0x01, 0x41];
    assert_eq!(der_form(&segmented).unwrap(), [0x31, 0x06, 0x04, 0x01, 0x41, 0x13, 0x01, 0x41]);
    // In neither order, and then by tag.
    let neither = [0x31, 0x08, 0x13, 0x01, 0x41, 0x30, 0x00, 0x04, 0x01, 0x07];
    assert!(!is_der_form(&neither, &Config::BER));
    let by_tag = [0x31, 0x08, 0x04, 0x01, 0x07, 0x30, 0x00, 0x13, 0x01, 0x41];
    assert_eq!(der_form(&neither).unwrap(), by_tag);
}

#[test]
fn relative_distinguished_names_are_put_in_order() {
    let attribute = |arc: u8, tag: u8, value: &str| {
        let len = u8::try_from(value.len()).unwrap();
        [&[0x30, 7 + len, 0x06, 0x03, 0x55, 0x04, arc, tag, len][..], value.as_bytes()].concat()
    };
    let rdn = |attributes: &[&[u8]]| {
        let body = attributes.concat();
        [&[0x31, u8::try_from(body.len()).unwrap()][..], &body].concat()
    };
    // commonName 2.5.4.3 as a UTF8String, serialNumber 2.5.4.5 as a PrintableString.
    let (cn, long, short) =
        (attribute(3, 0x0C, "AA"), attribute(5, 0x13, "BBB"), attribute(5, 0x13, "B"));
    // "SERIALNUMBER=BBB + CN=AA" and "CN=AA + SERIALNUMBER=BBB" are CN=AA+SERIALNUMBER=BBB.
    let sorted = rdn(&[&cn, &long]);
    assert_eq!(der_form(&rdn(&[&long, &cn])).unwrap(), sorted);
    assert_eq!(der_form(&sorted).unwrap(), sorted);
    assert!(is_der_form(&sorted, &Config::BER) && !is_der_form(&rdn(&[&long, &cn]), &Config::BER));
    // "SERIALNUMBER=B + CN=AA" and "CN=AA + SERIALNUMBER=B" are SERIALNUMBER=B+CN=AA.
    let sorted = rdn(&[&short, &cn]);
    assert_eq!(der_form(&rdn(&[&cn, &short])).unwrap(), sorted);
    assert_eq!(der_form(&sorted).unwrap(), sorted);
    // "CN=AA + CN=AA + CN=AA".
    let equal = rdn(&[&cn, &cn, &cn]);
    assert_eq!(der_form(&equal).unwrap(), equal);
    // In a name, in BER: SEQUENCE (indefinite) { the first unsorted, the second sorted }.
    let name = [&[0x30, 0x80][..], &rdn(&[&long, &cn]), &rdn(&[&short, &cn]), &[0, 0]].concat();
    let der = [&[0x30, 0x30][..], &rdn(&[&cn, &long]), &rdn(&[&short, &cn])].concat();
    assert_eq!(der_form(&name).unwrap(), der);
}

/// A CHARACTER STRING, universal 29, is no string in segments: its encoding is "the BER
/// encoding of the type as defined in 44.5 of Rec. ITU-T X.680" (X.690 8.24.1), a SEQUENCE,
/// and X.690 10.2 keeps the constructed form from "bitstring, octetstring and restricted
/// character string types". So one is read under DER, is in the DER form, and is written
/// in it with its members as they are.
#[test]
fn an_unrestricted_character_string_is_a_constructed_value() {
    // { identification [0] { fixed [5] NULL }, string-value [1] "abc" }
    let der = [0x3D, 0x09, 0xA0, 0x02, 0x85, 0x00, 0x81, 0x03, b'a', b'b', b'c'];
    let read = Any::from_der(&der).unwrap();
    assert_eq!((read.tag().number, read.contents()), (29, &der[2..]));
    assert!(is_der_form(&der, &Config::BER));
    assert_eq!(der_form(&der).unwrap(), der);
    let mut out = vec![0u8; definite_len(der.len())];
    let len = definite_out(&der, &mut out, &Config::BER, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ);
    assert_eq!(out[..len.unwrap()], der);

    // With an indefinite length it takes the DER form as any constructed value does, and
    // its members are not taken for an OCTET STRING's segments.
    let ber = [0x3D, 0x80, 0xA0, 0x02, 0x85, 0x00, 0x81, 0x03, b'a', b'b', b'c', 0x00, 0x00];
    assert!(Any::from_der(&ber).is_err());
    assert_eq!(der_form(&ber).unwrap(), der);

    // A restricted character string in segments is refused under DER as before.
    for tag in [0x2C, 0x33, 0x36, 0x3C, 0x3E] {
        let segments = [tag, 0x03, 0x04, 0x01, b'a'];
        let refused = Any::from_der(&segments).unwrap_err();
        assert_eq!(refused.kind(), &ErrorKind::ConstructedNotAllowed, "{tag:02x}");
        assert_eq!(der_form(&segments).unwrap(), [tag & !0x20, 0x01, b'a']);
    }
}
