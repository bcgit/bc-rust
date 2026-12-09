//! The no-alloc build's output matches known encodings.

use bouncycastle_asn1_no_alloc_check::{
    BUFFER, built_name, sample_to_heapless, sample_to_slice, sorted_rdn,
};

fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len()).step_by(2).map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn sample_encodes() {
    let expected = hex("30 1D
            A0 03 02 01 02
            02 02 01 00
            30 06 02 01 01 02 01 02
            31 06 02 01 03 02 01 04
            03 02 01 06");
    let mut out = [0u8; BUFFER];
    let len = sample_to_slice(&mut out).unwrap();
    assert_eq!(&out[..len], &expected[..]);
    assert_eq!(sample_to_heapless().unwrap().as_slice(), &expected[..]);
}

#[test]
fn rdn_sorts() {
    // CN sorts before O.
    let expected = hex("31 24 30 0D 06 03 55 04 03 13 06 55 73 65 72 20 31
               30 13 06 03 55 04 0A 13 0C 45 78 61 6D 70 6C 65 20 49 6E 63 2E");
    let mut out = [0u8; BUFFER];
    let len = sorted_rdn(&mut out).unwrap();
    assert_eq!(&out[..len], &expected[..]);
}

#[test]
fn built_name_encodes() {
    let expected = hex("30 35 31 0B 30 09 06 03 55 04 06 13 02 55 53
               31 15 30 13 06 03 55 04 0A 13 0C 45 78 61 6D 70 6C 65 20 49 6E 63 2E
               31 0F 30 0D 06 03 55 04 03 13 06 55 73 65 72 20 31");
    let mut out = [0u8; BUFFER];
    let len = built_name(&mut out).unwrap();
    assert_eq!(&out[..len], &expected[..]);
}
