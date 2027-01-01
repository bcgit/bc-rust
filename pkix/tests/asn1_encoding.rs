#[path = "asn1_common/mod.rs"]
mod common;

use bouncycastle_pkix::asn1::codec::{Identifier, Length};
use bouncycastle_pkix::asn1::stream::{StreamEncoder, Tokenizer};
use bouncycastle_pkix::asn1::*;
use common::{hex, run};
use proptest::prelude::*;

fn id(tag: Tag, constructed: bool) -> Identifier {
    Identifier { tag, constructed }
}

#[test]
fn encode_to_slice_checks_size_first_and_writes_nothing() {
    let value = OctetString::new(&[1, 2, 3, 4]);
    assert_eq!(value.encoded_len().unwrap(), 6);
    for size in 0..6 {
        let mut buf = vec![0xEE; size];
        let e = encode_to_slice(&value, &mut buf).unwrap_err();
        assert_eq!(e.kind(), &ErrorKind::InsufficientSize { required: 6 });
        assert!(buf.iter().all(|&b| b == 0xEE), "nothing written");
    }
    let mut buf = [0u8; 10];
    assert_eq!(encode_to_slice(&value, &mut buf).unwrap(), &hex("04 04 01 02 03 04")[..]);
    assert_eq!(&buf[6..], &[0; 4]);
}

#[test]
fn value_errors_propagate_with_question_mark() {
    fn build(bytes: &[u8]) -> Result<Int<'_>, Error> {
        Ok(Int::new(bytes)?)
    }
    let e = build(&[0x00, 0x01]).unwrap_err();
    assert_eq!(e.kind(), &ErrorKind::InvalidValue(ValueError::IntegerNotMinimal));
    assert_eq!(e.offset(), 0);
    assert_eq!(build(&[0x05]).unwrap().as_bytes(), [0x05]);
}

#[test]
fn writer_reports_the_total_size_needed() {
    let mut buf = [0u8; 4];
    let mut w = Writer::new(&mut buf);
    w.write_header(id(Tag::OCTET_STRING, false), 2).unwrap();
    assert_eq!(w.position(), 2);
    let e = w.write_bytes(&[1, 2, 3]).unwrap_err();
    assert_eq!(e.kind(), &ErrorKind::InsufficientSize { required: 5 });
    assert_eq!(w.position(), 2);
    w.write_bytes(&[1, 2]).unwrap();
    assert_eq!(buf, [0x04, 0x02, 1, 2]);
}

#[test]
fn large_lengths_use_long_form() {
    let data = vec![7u8; 300];
    let value = OctetString::new(&data);
    let mut buf = vec![0u8; 304];
    let out = encode_to_slice(&value, &mut buf).unwrap();
    assert_eq!(&out[..4], &[0x04, 0x82, 0x01, 0x2C]);
    let back = SliceReader::new(out, &Config::DER).read::<OctetString>().unwrap();
    assert_eq!(back.as_bytes(), &data[..]);
    assert_eq!(header_len(Tag::OCTET_STRING, false, 300), 4);
}

#[test]
fn sequences_and_collections_encode() {
    let ints = [1u8, 2, 3];
    let seq = SequenceOf::from_slice(&ints);
    let mut buf = [0u8; 16];
    assert_eq!(
        encode_to_slice(&seq, &mut buf).unwrap(),
        &hex("30 09 02 01 01 02 01 02 02 01 03")[..]
    );
    let empty: [u8; 0] = [];
    assert_eq!(encode_to_slice(&SequenceOf::from_slice(&empty), &mut buf).unwrap(), &[0x30, 0x00]);
    assert_eq!(
        encode_to_slice(&SetOf::from_slice(&ints), &mut buf).unwrap(),
        &hex("31 09 02 01 01 02 01 02 02 01 03")[..]
    );
    assert_eq!(
        encode_to_slice(&SetOf::from_slice(&[2u8, 1]), &mut buf).unwrap_err().kind(),
        &ErrorKind::SetOfNotSorted
    );
    // Option encodes nothing when absent.
    assert_eq!(None::<u8>.encoded_len().unwrap(), 0);
    assert_eq!(Some(5u8).encoded_len().unwrap(), 3);
}

#[cfg(feature = "alloc")]
#[test]
fn vec_is_a_sequence_of() {
    let v = vec![1u8, 2];
    let mut buf = [0u8; 8];
    let out = encode_to_slice(&v, &mut buf).unwrap();
    assert_eq!(out, &hex("30 06 02 01 01 02 01 02")[..]);
    let back = SliceReader::new(out, &Config::DER).read::<Vec<u8>>().unwrap();
    assert_eq!(back, v);
}

#[cfg(feature = "heapless")]
#[test]
fn heapless_vec_is_bounded() {
    let bytes = hex("30 09 02 01 01 02 01 02 02 01 03");
    let ok = SliceReader::new(&bytes, &Config::DER).read::<heapless::Vec<u8, 3>>().unwrap();
    assert_eq!(ok.as_slice(), &[1, 2, 3]);
    let e = SliceReader::new(&bytes, &Config::DER).read::<heapless::Vec<u8, 2>>().unwrap_err();
    assert_eq!((e.kind(), e.offset()), (&ErrorKind::CapacityExceeded, 8));
    let mut buf = [0u8; 16];
    assert_eq!(encode_to_slice(&ok, &mut buf).unwrap(), &bytes[..]);
}

#[cfg(feature = "heapless")]
#[test]
fn encode_to_heapless_is_bounded() {
    let value = OctetString::new(&[1, 2, 3, 4]);
    let owned = encode_to_heapless::<_, 6>(&value).unwrap();
    assert_eq!(owned.as_slice(), &hex("04 04 01 02 03 04")[..]);
    let e = encode_to_heapless::<_, 5>(&value).unwrap_err();
    let mut short = [0u8; 5];
    assert_eq!(e, encode_to_slice(&value, &mut short).unwrap_err());
    assert_eq!(e.kind(), &ErrorKind::InsufficientSize { required: 6 });
}

fn stream(rules: Rules, steps: &[Step]) -> Result<Vec<u8>, Error> {
    let mut encoder = StreamEncoder::<4>::new(rules);
    let mut out = Vec::new();
    for step in steps {
        let mut buf = [0u8; 32];
        let n = match step {
            Step::Begin(i, l) => encoder.begin(*i, *l, &mut buf)?,
            Step::Content(c) => encoder.content(c, &mut buf)?,
            Step::End => encoder.end(&mut buf)?,
        };
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

enum Step {
    Begin(Identifier, Length),
    Content(&'static [u8]),
    End,
}

#[test]
fn stream_encoder_definite_and_indefinite() {
    use Step::*;
    let octets = id(Tag::OCTET_STRING, false);
    let seq = id(Tag::SEQUENCE, true);
    let out = stream(
        Rules::DER,
        &[Begin(octets, Length::Definite(4)), Content(&[1, 2]), Content(&[3, 4]), End],
    )
    .unwrap();
    assert_eq!(out, hex("04 04 01 02 03 04"));
    let out = stream(
        Rules::DER,
        &[
            Begin(seq, Length::Definite(8)),
            Begin(octets, Length::Definite(1)),
            Content(&[9]),
            End,
            Begin(octets, Length::Definite(3)),
            Content(&[1, 2, 3]),
            End,
            End,
        ],
    )
    .unwrap();
    assert_eq!(out, hex("30 08 04 01 09 04 03 01 02 03"));
    let constructed_octets = id(Tag::OCTET_STRING, true);
    let out = stream(
        Rules::BER,
        &[
            Begin(constructed_octets, Length::Indefinite),
            Begin(octets, Length::Definite(2)),
            Content(&[1, 2]),
            End,
            Begin(octets, Length::Definite(1)),
            Content(&[3]),
            End,
            End,
        ],
    )
    .unwrap();
    assert_eq!(out, hex("24 80 04 02 01 02 04 01 03 00 00"));
    // The output is what the tokenizer reads back.
    let events = run(&mut Tokenizer::<8>::new(Config::BER), &out, 3).unwrap();
    assert_eq!(events.len(), 1 + 2 * 3 + 1 + 1 - 1 + 1 - 1);
    // An indefinite SEQUENCE inside a definite one counts its header and end-of-contents.
    let out = stream(
        Rules::BER,
        &[
            Begin(seq, Length::Definite(6)),
            Begin(seq, Length::Indefinite),
            Begin(octets, Length::Definite(0)),
            End,
            End,
            End,
        ],
    )
    .unwrap();
    assert_eq!(out, hex("30 06 30 80 04 00 00 00"));
}

#[test]
fn stream_encoder_enforces_lengths_and_state() {
    use Step::*;
    let octets = id(Tag::OCTET_STRING, false);
    let seq = id(Tag::SEQUENCE, true);
    let kind = |steps: &[Step], rules| stream(rules, steps).unwrap_err().kind().clone();
    assert_eq!(
        kind(&[Begin(seq, Length::Indefinite)], Rules::DER),
        ErrorKind::IndefiniteNotAllowed
    );
    assert_eq!(
        kind(&[Begin(octets, Length::Indefinite)], Rules::BER),
        ErrorKind::IndefiniteOnPrimitive
    );
    assert_eq!(
        kind(&[Begin(octets, Length::Definite(1)), Content(&[1, 2])], Rules::DER),
        ErrorKind::ChildOverrunsParent
    );
    assert_eq!(
        kind(&[Begin(octets, Length::Definite(2)), Content(&[1]), End], Rules::DER),
        ErrorKind::Truncated
    );
    assert_eq!(kind(&[End], Rules::DER), ErrorKind::InvalidState);
    assert_eq!(kind(&[Content(&[1])], Rules::DER), ErrorKind::InvalidState);
    assert_eq!(
        kind(&[Begin(seq, Length::Definite(0)), Content(&[1])], Rules::DER),
        ErrorKind::InvalidState
    );
    assert_eq!(
        kind(&[Begin(octets, Length::Definite(1)), Begin(octets, Length::Definite(0))], Rules::DER),
        ErrorKind::InvalidState
    );
    // A child must fit its definite-length parent.
    assert_eq!(
        kind(&[Begin(seq, Length::Definite(2)), Begin(octets, Length::Definite(1))], Rules::DER),
        ErrorKind::ChildOverrunsParent
    );
    assert_eq!(
        kind(
            &[
                Begin(seq, Length::Definite(4)),
                Begin(seq, Length::Indefinite),
                Begin(octets, Length::Definite(1))
            ],
            Rules::BER
        ),
        ErrorKind::ChildOverrunsParent
    );
    // Depth.
    let deep: Vec<Step> = (0..5).map(|i| Begin(seq, Length::Definite(1000 - 100 * i))).collect();
    assert_eq!(kind(&deep, Rules::DER), ErrorKind::DepthExceeded);
}

#[test]
fn stream_encoder_insufficient_size_changes_nothing() {
    let mut encoder = StreamEncoder::<4>::new(Rules::BER);
    let octets = id(Tag::OCTET_STRING, false);
    let mut tiny = [0xEE; 1];
    let e = encoder.begin(octets, Length::Definite(2), &mut tiny).unwrap_err();
    assert_eq!(e.kind(), &ErrorKind::InsufficientSize { required: 2 });
    assert_eq!((tiny, encoder.depth()), ([0xEE], 0));
    let mut buf = [0u8; 8];
    let n = encoder.begin(octets, Length::Definite(2), &mut buf).unwrap();
    let e = encoder.content(&[1, 2], &mut buf[..1]).unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::InsufficientSize { required: 2 }));
    assert_eq!(encoder.content(&[1, 2], &mut buf[n..]).unwrap(), 2);
    assert_eq!(encoder.end(&mut []).unwrap(), 0);
    let mut one = [0xEE; 1];
    encoder.begin(id(Tag::SEQUENCE, true), Length::Indefinite, &mut buf).unwrap();
    assert!(encoder.end(&mut one).is_err());
    assert_eq!(one, [0xEE]);
    assert_eq!(encoder.depth(), 1);
    assert_eq!(encoder.end(&mut buf).unwrap(), 2);
}

#[test]
fn interval_sets() {
    const A: IntervalSet = IntervalSet::range(0, 10).union(&IntervalSet::range(20, 30)).unwrap();
    const B: IntervalSet = A.except(&IntervalSet::single(25)).unwrap();
    const C: IntervalSet = A.intersection(&IntervalSet::range(5, 25)).unwrap();
    const D: IntervalSet = IntervalSet::ALL.except(&IntervalSet::range(3, 4)).unwrap();
    const SIZES: IntervalSet = IntervalSet::single(6)
        .union(&IntervalSet::single(8))
        .unwrap()
        .union(&IntervalSet::single(12))
        .unwrap()
        .union(&IntervalSet::single(16))
        .unwrap();
    const OVERLAP: IntervalSet = IntervalSet::range(0, 5).union(&IntervalSet::range(6, 9)).unwrap();
    let members = |s: &IntervalSet| (-2..40).filter(|&v| s.contains(v)).collect::<Vec<i128>>();
    assert_eq!(members(&A), (0..=10).chain(20..=30).collect::<Vec<_>>());
    assert_eq!(members(&B), (0..=10).chain(20..=24).chain(26..=30).collect::<Vec<_>>());
    assert_eq!(members(&C), (5..=10).chain(20..=25).collect::<Vec<_>>());
    assert!(!D.contains(3) && !D.contains(4) && D.contains(2) && D.contains(5));
    assert!(D.contains(i128::MIN) && D.contains(i128::MAX));
    assert_eq!(members(&SIZES), [6, 8, 12, 16]);
    assert_eq!(members(&OVERLAP), (0..=9).collect::<Vec<_>>(), "adjacent intervals merge");
    assert!(IntervalSet::EMPTY.union(&IntervalSet::EMPTY) == Some(IntervalSet::EMPTY));
    assert!(
        IntervalSet::open_range(0, 10).contains(1) && !IntervalSet::open_range(0, 10).contains(0)
    );
    assert!(IntervalSet::range(5, 1) == IntervalSet::EMPTY);
    let sized = OctetString::new(&[0; 8]);
    assert!(check_size(&SIZES, &sized));
    assert!(!check_size(&SIZES, &OctetString::new(&[0; 7])));
    assert!(check_range(&A, &Int::new(&[0x0A]).unwrap()));
    assert!(!check_range(&A, &Int::new(&[0x00, 0xFF]).unwrap()));
    assert!(!check_range(
        &A,
        &Int::new(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap()
    ));
    assert!(check_range(&IntervalSet::range(i128::MIN, 5), &Int::new(&[0x80; 1]).unwrap()));
    assert!(check_alphabet(
        &IntervalSet::range('a' as i128, 'z' as i128),
        &UTF8String::new("hello")
    ));
    assert!(!check_alphabet(
        &IntervalSet::range('a' as i128, 'z' as i128),
        &UTF8String::new("Hello")
    ));
}

#[test]
fn interval_set_overflow_is_none() {
    // MAX_INTERVALS disjoint points fill the set.
    let mut full = IntervalSet::EMPTY;
    for i in 0..MAX_INTERVALS as i128 {
        full = full.union(&IntervalSet::single(2 * i)).unwrap();
    }
    assert!(full.union(&IntervalSet::single(1000)).is_none());
    assert!(full.union(&IntervalSet::single(1)).is_some(), "merging stays within capacity");
    assert!(IntervalSet::ALL.except(&full).is_none());
    assert_eq!(full.intersection(&IntervalSet::ALL), Some(full.clone()));
}

proptest! {
    #[test]
    fn interval_algebra_matches_set_semantics(
        a in proptest::collection::vec((0i128..60, 0i128..8), 0..5),
        b in proptest::collection::vec((0i128..60, 0i128..8), 0..5),
    ) {
        let build = |parts: &[(i128, i128)]| {
            parts.iter().fold(IntervalSet::EMPTY, |acc, &(lo, len)| acc.union(&IntervalSet::range(lo, lo + len)).unwrap())
        };
        let (sa, sb) = (build(&a), build(&b));
        for v in -2..70 {
            let (ia, ib) = (sa.contains(v), sb.contains(v));
            prop_assert_eq!(sa.union(&sb).unwrap().contains(v), ia || ib);
            prop_assert_eq!(sa.intersection(&sb).unwrap().contains(v), ia && ib);
            prop_assert_eq!(sa.except(&sb).unwrap().contains(v), ia && !ib);
        }
    }

    #[test]
    fn stream_encoder_matches_one_shot_encoding(data in proptest::collection::vec(any::<u8>(), 0..400), split in 0usize..400) {
        let value = OctetString::new(&data);
        let mut one_shot = vec![0u8; data.len() + 8];
        let expected = encode_to_slice(&value, &mut one_shot).unwrap().to_vec();
        let mut encoder = StreamEncoder::<2>::new(Rules::DER);
        let mut out = vec![0u8; data.len() + 8];
        let mut used = encoder.begin(id(Tag::OCTET_STRING, false), Length::Definite(data.len() as u64), &mut out).unwrap();
        let cut = split.min(data.len());
        used += encoder.content(&data[..cut], &mut out[used..]).unwrap();
        used += encoder.content(&data[cut..], &mut out[used..]).unwrap();
        used += encoder.end(&mut out[used..]).unwrap();
        prop_assert_eq!(&out[..used], &expected[..]);
    }
}

// --- Encoding conveniences ----------------------------------------------------------------

#[test]
fn identifier_of_and_write_header_of() {
    assert_eq!(Identifier::of::<Int>(), id(Tag::INTEGER, false));
    assert_eq!(Identifier::of::<SetOf<Int>>(), id(Tag::SET, true));
    assert_eq!(Identifier::of::<Explicit<3, Int>>(), id(Tag::context(3), true));
    let mut buf = [0u8; 2];
    let mut w = Writer::new(&mut buf);
    w.write_header_of::<SequenceOf<Int>>(0).unwrap();
    assert_eq!(buf, [0x30, 0x00]);
}

#[test]
fn named_bits_from_a_mask() {
    let mut scratch = [0xEE; 8];
    let mut der = |mask: u64| {
        let bits = NamedBits::from_bits(mask, &mut scratch);
        let mut out = [0u8; 16];
        encode_to_slice(&bits, &mut out).unwrap().to_vec()
    };
    // keyCertSign (5) and cRLSign (6).
    assert_eq!(der(1 << 5 | 1 << 6), hex("03 02 01 06"));
    // digitalSignature only.
    assert_eq!(der(1), hex("03 02 07 80"));
    assert_eq!(der(0), hex("03 01 00"));
    // decipherOnly (8) spills into a second octet.
    assert_eq!(der(1 << 8 | 1), hex("03 03 07 80 80"));
    assert_eq!(der(u64::MAX), hex("03 09 00 FF FF FF FF FF FF FF FF"));
    assert_eq!(der(1 << 63), hex("03 09 00 00 00 00 00 00 00 00 01"));

    let mut scratch = [0u8; 8];
    let bits = NamedBits::from_bits(0b1010_0001, &mut scratch);
    assert_eq!(bits.as_bit_string().ones().collect::<Vec<_>>(), [0, 5, 7]);
    assert!(bits.is_set(7) && !bits.is_set(6) && !bits.is_set(8));
}

/// `Debug` of a writer gives its lengths, and neither what was written nor what the buffer held.
#[test]
fn debug_of_a_writer_shows_no_octet() {
    let mut buffer = [0xAB; 8];
    let mut writer = Writer::new(&mut buffer);
    writer.write_bytes(&[0xCD; 3]).unwrap();
    assert_eq!(format!("{writer:?}"), "Writer(<3 of 8 octets>)");
}

/// Nor does that of a reader, of what it has not read.
#[test]
fn debug_of_a_reader_shows_no_octet() {
    let mut reader = SliceReader::new(&[0x05, 0x00, 0x04, 0x02, 0xAB, 0xCD], &Config::DER);
    reader.read::<Null>().unwrap();
    assert_eq!(format!("{reader:?}"), "SliceReader(<4 octets left at offset 2>)");
}
