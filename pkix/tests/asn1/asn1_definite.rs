//! `definite_out`: BER re-encoded with definite lengths and primitive strings.

use bouncycastle_pkix::asn1::codec::Identifier;
use bouncycastle_pkix::asn1::{
    Any, BitString, Config, ErrorKind, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ, OctetString, Tag,
    decode_from_slice, definite_len, definite_out, has_constructed_strings,
};

fn definite(ber: &[u8]) -> Vec<u8> {
    let mut out = vec![0xA5u8; definite_len(ber.len())];
    let len =
        definite_out(ber, &mut out, &Config::BER, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ).unwrap();
    assert!(out[len..].iter().all(|b| *b == 0), "nothing is left past the value");
    out.truncate(len);
    out
}

#[test]
fn lengths_become_definite_and_strings_primitive() {
    // SEQUENCE (indefinite) { INTEGER 5, OCTET STRING (constructed, indefinite) { "ab",
    // OCTET STRING (constructed) { "c" }, "" }, [0] (indefinite) { NULL } }
    let ber = [
        0x30, 0x80, 0x02, 0x01, 0x05, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x24, 0x03, 0x04, 0x01,
        b'c', 0x04, 0x00, 0x00, 0x00, 0xA0, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert!(has_constructed_strings(&ber, &Config::BER, NO_IMPLICIT_STRINGS).unwrap());
    let der = definite(&ber);
    assert_eq!(
        der,
        [0x30, 0x0C, 0x02, 0x01, 0x05, 0x04, 0x03, b'a', b'b', b'c', 0xA0, 0x02, 0x05, 0x00]
    );
    assert!(!has_constructed_strings(&der, &Config::BER, NO_IMPLICIT_STRINGS).unwrap());
    // What is already so is written as it is, and a long-form length in its shortest form.
    assert_eq!(definite(&der), der);
    assert_eq!(definite(&[0x04, 0x81, 0x01, 0x07]), [0x04, 0x01, 0x07]);
    // Indefinite lengths alone are not a reason to re-encode.
    let indefinite = [0x30, 0x80, 0x05, 0x00, 0x00, 0x00];
    assert!(!has_constructed_strings(&indefinite, &Config::BER, NO_IMPLICIT_STRINGS).unwrap());
    assert_eq!(definite(&indefinite), [0x30, 0x02, 0x05, 0x00]);
}

#[test]
fn a_bit_string_keeps_its_unused_bits() {
    // BIT STRING (constructed) { 0 unused: A5, 3 unused: F8 }
    let ber = [0x23, 0x80, 0x03, 0x02, 0x00, 0xA5, 0x03, 0x02, 0x03, 0xF8, 0x00, 0x00];
    let der = definite(&ber);
    assert_eq!(der, [0x03, 0x03, 0x03, 0xA5, 0xF8]);
    let bits: BitString<'_> = decode_from_slice(&der, &Config::DER).unwrap();
    assert_eq!((bits.unused_bits(), bits.data()), (3, &[0xA5, 0xF8][..]));
    // A primitive one, and an empty one.
    assert_eq!(definite(&[0x03, 0x02, 0x04, 0xF0]), [0x03, 0x02, 0x04, 0xF0]);
    assert_eq!(definite(&[0x03, 0x01, 0x00]), [0x03, 0x01, 0x00]);
    // A segment with unused bits that is not the last.
    let mut out = [0u8; 64];
    let bad = [0x23, 0x08, 0x03, 0x02, 0x03, 0xF8, 0x03, 0x02, 0x00, 0xA5];
    assert!(
        definite_out(&bad, &mut out, &Config::BER, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ).is_err()
    );
}

#[test]
fn a_string_under_an_implicit_tag_is_named_by_the_caller() {
    // SEQUENCE { [0] (constructed) { OCTET STRING "ab", OCTET STRING "c" } }
    let ber = [0x30, 0x80, 0xA0, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0, 0, 0, 0];
    let zero = Identifier { tag: Tag::context(0), constructed: true };
    let named = |path: &[Identifier]| path.len() == 2 && path[1] == zero;
    assert!(!has_constructed_strings(&ber, &Config::BER, NO_IMPLICIT_STRINGS).unwrap());
    assert!(has_constructed_strings(&ber, &Config::BER, &named).unwrap());

    // Unnamed it stays a value with two members; named it is one string.
    assert_eq!(definite(&ber), [0x30, 0x09, 0xA0, 0x07, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c']);
    let mut out = vec![0u8; definite_len(ber.len())];
    let len = definite_out(&ber, &mut out, &Config::BER, &named, NO_VALUES_AS_READ).unwrap();
    assert_eq!(out[..len], [0x30, 0x05, 0x80, 0x03, b'a', b'b', b'c']);

    // A member that is not an OCTET STRING is refused in a string that was named.
    let ber = [0x30, 0x06, 0xA0, 0x04, 0x04, 0x00, 0x05, 0x00];
    let e = definite_out(&ber, &mut out, &Config::BER, &named, NO_VALUES_AS_READ).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::UnexpectedTag { .. }), "{e:?}");
    assert!(out.iter().all(|b| *b == 0), "nothing is left after an error");
}

#[test]
fn what_is_refused() {
    let mut out = [0xA5u8; 64];
    let run = |ber: &[u8], out: &mut [u8]| {
        definite_out(ber, out, &Config::BER, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ)
            .map_err(|e| e.kind().clone())
    };
    assert_eq!(run(&[0x05, 0x00, 0x00], &mut out), Err(ErrorKind::TrailingData));
    assert_eq!(run(&[0x30, 0x80, 0x05, 0x00], &mut out), Err(ErrorKind::Truncated));
    assert_eq!(run(&[], &mut out), Err(ErrorKind::Truncated));
    // A segment of another type in a constructed OCTET STRING.
    assert!(run(&[0x24, 0x02, 0x05, 0x00], &mut out).is_err());
    // An output that is too short, by one octet and by all of them: the header's room is
    // fifteen octets until the length is known.
    let value = [0x04, 0x03, 1, 2, 3];
    assert!(matches!(run(&value, &mut []), Err(ErrorKind::InsufficientSize { .. })));
    assert!(matches!(run(&value, &mut out[..17]), Err(ErrorKind::InsufficientSize { .. })));
    assert_eq!(run(&value, &mut out[..18]), Ok(5));
    // Thirty-two levels are followed and the thirty-third is not.
    let nested = |levels: usize| {
        let mut ber = vec![0x05, 0x00];
        for _ in 0..levels {
            ber = [&[0x30, ber.len() as u8][..], &ber].concat();
        }
        ber
    };
    let mut out = vec![0u8; definite_len(128)];
    assert!(run(&nested(31), &mut out).is_ok());
    assert_eq!(run(&nested(32), &mut out), Err(ErrorKind::DepthExceeded));
}

/// A large value whose lengths take more octets in the definite form fits the stated length.
#[test]
fn the_stated_length_is_enough() {
    // Indefinite-length values nested 20 deep around 70 000 octets in segments of 1 000.
    let mut ber: Vec<u8> = Vec::new();
    for _ in 0..20 {
        ber.extend([0x30, 0x80]);
    }
    ber.extend([0x24, 0x80]);
    for i in 0..70u8 {
        ber.extend([0x04, 0x82, 0x03, 0xE8]);
        ber.extend(std::iter::repeat_n(i, 1000));
    }
    ber.extend(std::iter::repeat_n(0, 2 * 21));
    let der = definite(&ber);
    // Twenty headers of five octets and the string's, around the 70 000.
    assert_eq!(der.len(), 70_000 + 21 * 5);
    let mut value: Any<'_> = decode_from_slice(&der, &Config::DER).unwrap();
    for _ in 0..20 {
        value = decode_from_slice(value.contents(), &Config::DER).unwrap();
    }
    let string = value.decode_as::<OctetString<'_>>(&Config::DER).unwrap();
    assert_eq!(string.as_bytes().len(), 70_000);
}

/// A constructed BIT STRING of no segments grows by half, the most anything does, and the
/// stated length covers it.
#[test]
fn the_stated_length_covers_what_grows_most() {
    let mut ber = vec![0x30, 0x80];
    for _ in 0..2000 {
        ber.extend([0x23, 0x00]);
    }
    ber.extend([0, 0]);
    let der = definite(&ber);
    assert_eq!(der.len(), 4 + 3 * 2000);
    assert_eq!(der[4..7], [0x03, 0x01, 0x00]);
}

/// A value the caller names is copied as it was read, whatever lengths and strings it has,
/// where the same thing outside it is written again.
#[test]
fn a_value_kept_as_read_is_not_written_again() {
    let one = Identifier { tag: Tag::context(1), constructed: true };
    let kept = |path: &[Identifier]| path.len() == 2 && path[1] == one;
    // DER, the header's own length in the long form, a member's, an indefinite member with
    // a string in segments, and the value itself under an indefinite length.
    let cases: [&[u8]; 5] = [
        &[0xA1, 0x06, 0x30, 0x04, 0x04, 0x02, b'a', b'b'],
        &[0xA1, 0x81, 0x06, 0x30, 0x04, 0x04, 0x02, b'a', b'b'],
        &[0xA1, 0x07, 0x30, 0x81, 0x04, 0x04, 0x02, b'a', b'b'],
        &[0xA1, 0x0C, 0x30, 0x80, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0, 0, 0, 0],
        &[0xA1, 0x80, 0x30, 0x04, 0x04, 0x02, b'a', b'b', 0, 0],
    ];
    for kept_value in cases {
        // SEQUENCE (indefinite) { OCTET STRING in segments, the [1], NULL }
        let ber =
            [&[0x30, 0x80, 0x24, 0x03, 0x04, 0x01, 0x78][..], kept_value, &[5, 0, 0, 0]].concat();
        let mut out = [0xAAu8; 600];
        let len = definite_out(&ber, &mut out, &Config::BER, NO_IMPLICIT_STRINGS, &kept).unwrap();
        let expected = [
            &[0x30, u8::try_from(kept_value.len() + 5).unwrap(), 0x04, 0x01, 0x78][..],
            kept_value,
            &[5, 0],
        ]
        .concat();
        assert_eq!(out[..len], expected[..], "{kept_value:02x?}");
        assert!(out[len..].iter().all(|b| *b == 0));
        // With no room for it, nothing is left.
        let short = len - 3;
        let e = definite_out(&ber, &mut out[..short], &Config::BER, NO_IMPLICIT_STRINGS, &kept);
        assert!(matches!(e.unwrap_err().kind(), ErrorKind::InsufficientSize { .. }));
        assert!(out[..short].iter().all(|b| *b == 0));
    }
}
