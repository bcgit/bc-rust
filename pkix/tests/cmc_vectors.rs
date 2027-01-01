//! bc-java's encodings of CMC's structures, kept in bc-test-data's `pkix/cmc`, which has the
//! program that wrote them (`tests/bc_java/CmcInterop.java`).

use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;

mod cmc_common;
use cmc_common::{from_hex, reencode, refusal};

/// The `<case> <hex>` lines of `structure`'s file, which are `count`.
fn cases(structure: &str, count: usize) -> Vec<(String, Vec<u8>)> {
    let file = format!("{structure}.txt");
    let cases: Vec<_> = bc_test_data("pkix/cmc", &file)
        .lines()
        .map(|line| {
            let (case, hex) = line.split_once(' ').unwrap_or_else(|| panic!("{file}: {line}"));
            (case.to_string(), from_hex(hex))
        })
        .collect();
    assert_eq!(cases.len(), count, "{file}: expected {count} cases");
    cases
}

#[test]
fn each_structure_is_read_and_written_again() {
    for (structure, count) in [
        ("BodyPartID", 10),
        ("BodyPartPath", 3),
        ("BodyPartReference", 2),
        ("TaggedAttribute", 8),
        ("TaggedCertificationRequest", 2),
        ("TaggedRequest", 4),
        ("TaggedContentInfo", 2),
        ("OtherMsg", 2),
        ("CMCUnsignedData", 2),
        ("PKIData", 5),
        ("PKIResponse", 3),
    ] {
        for (case, encoding) in cases(structure, count) {
            assert_eq!(reencode(structure, &encoding), Ok(encoding), "{structure} {case}");
        }
    }
}

#[test]
fn what_rfc_10002_does_not_allow_is_refused() {
    for (case, encoding) in cases("Refused", 10) {
        let structure = case.split_once('-').unwrap().0;
        assert_eq!(reencode(structure, &encoding), Err(refusal(&case)), "{case}");
    }
}
