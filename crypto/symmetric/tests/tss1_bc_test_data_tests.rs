//! The KMIP 2.1 split-key test cases in bc-test-data's `crypto/split` (OASIS KMIP Test Cases
//! Version 2.1, Committee Note 01): TC-SJ-2-21 splits a registered AES key into four parts at
//! threshold 2 with `PolynomialSharingGF2_8`, and TC-SJ-3-21 registers those parts and joins
//! two of them. The parts are TSS1 shares over polynomial 011D, without their IDs, which are the
//! parts' `KeyPartIdentifier`s: every pair of them recombines to the key, and one part alone is
//! refused, as the files' failing `JoinSplitKey` of a single part is.
//!
//! TC-SJ-1-21 has no key material, and TC-SJ-4-21 is a split by `XOR`, which is not TSS1.

use bouncycastle_core::hex;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_symmetric::tss1::{TSS1_011B, TSS1_011D, TSS1Error};
use core::num::NonZeroU8;

/// The `value` attribute of the first `<tag ...>` element in `text`.
fn value_of<'a>(text: &'a str, tag: &str) -> &'a str {
    let start = text.find(&format!("<{tag} ")).unwrap_or_else(|| panic!("no <{tag}>"));
    let rest = &text[start..];
    let value = rest.find("value=\"").unwrap() + "value=\"".len();
    let end = rest[value..].find('"').unwrap();
    &rest[value..value + end]
}

/// The bodies of every `<tag>` element in `text`.
fn elements<'a>(text: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    text.split(&open).skip(1).map(|body| &body[..body.find(&close).unwrap()]).collect()
}

struct SplitKeyCase {
    /// The key: the `KeyMaterial` of every `<SymmetricKey>` in the file, which must agree.
    key: Vec<u8>,
    /// Each part as a TSS1 share: its `KeyPartIdentifier`, then its `KeyMaterial`.
    shares: Vec<Vec<u8>>,
    threshold: NonZeroU8,
}

fn load(filename: &str) -> Option<SplitKeyCase> {
    let xml = bc_test_data("crypto/split", filename)?;
    let keys: Vec<Vec<u8>> = elements(&xml, "SymmetricKey")
        .iter()
        .map(|key| hex::decode(value_of(key, "KeyMaterial")).unwrap())
        .collect();
    assert!(!keys.is_empty(), "{filename}: no key");
    assert!(keys.iter().all(|key| key == &keys[0]), "{filename}: the keys differ");

    let mut threshold = None;
    let mut shares = Vec::new();
    for part in elements(&xml, "SplitKey") {
        assert_eq!(value_of(part, "SplitKeyMethod"), "PolynomialSharingGF2_8", "{filename}");
        let t: u8 = value_of(part, "SplitKeyThreshold").parse().unwrap();
        assert_eq!(*threshold.get_or_insert(t), t, "{filename}: one threshold");
        let mut share = vec![value_of(part, "KeyPartIdentifier").parse::<u8>().unwrap()];
        share.extend(hex::decode(value_of(part, "KeyMaterial")).unwrap());
        shares.push(share);
    }
    assert_eq!(shares.len(), 4, "{filename}");
    let threshold = NonZeroU8::new(threshold.unwrap()).unwrap();
    Some(SplitKeyCase { key: keys[0].clone(), shares, threshold })
}

fn check(filename: &str) {
    let Some(case) = load(filename) else { return };
    assert_eq!(case.threshold.get(), 2);
    for (i, a) in case.shares.iter().enumerate() {
        for b in case.shares.iter().skip(i + 1) {
            let mut out = vec![0u8; case.key.len()];
            for pair in [[&a[..], &b[..]], [&b[..], &a[..]]] {
                assert_eq!(TSS1_011D::recombine_out(&pair, case.threshold, &mut out), Ok(16));
                assert_eq!(out, case.key, "{filename}: parts {} and {}", a[0], b[0]);
                // The same parts over the other polynomial do not give the key.
                assert_eq!(TSS1_011B::recombine_out(&pair, case.threshold, &mut out), Ok(16));
                assert_ne!(out, case.key, "{filename}: parts {} and {} over 011B", a[0], b[0]);
            }
        }
        let mut out = [0u8; 16];
        assert_eq!(
            TSS1_011D::recombine_out(&[&a[..]], case.threshold, &mut out),
            Err(TSS1Error::NotEnoughShares)
        );
    }
}

#[test]
fn kmip_tc_sj_2_21() {
    check("TC-SJ-2-21.xml");
}

#[test]
fn kmip_tc_sj_3_21() {
    check("TC-SJ-3-21.xml");
}
