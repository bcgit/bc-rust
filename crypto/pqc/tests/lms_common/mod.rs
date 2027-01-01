//! Shared by the LMS test files: readers for bc-test-data's `pqc/crypto/lms`.
//!
//! The library has no LMS signer, and neither do its tests: every signature here was made
//! elsewhere.

#![allow(dead_code)]

use bouncycastle_core::hex;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::lms::LMSPublicKey;

pub const TEST_DATA_DIR: &str = "pqc/crypto/lms";

/// The blocks of a file in the layout of RFC 8554, Appendix F: a block starts at a line that
/// starts with `!`, and its bytes are the hex after each `$`, up to a `#` or the end of the
/// line.
pub fn rfc_blocks(filename: &str) -> Vec<Vec<u8>> {
    let contents = bc_test_data(TEST_DATA_DIR, filename);
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    for line in contents.lines() {
        if line.starts_with('!') || blocks.is_empty() {
            blocks.push(Vec::new());
        }
        if let Some((_, after)) = line.split_once('$') {
            let hex_digits = after.split('#').next().unwrap().trim();
            let bytes = hex::decode(hex_digits)
                .unwrap_or_else(|e| panic!("{filename}: {hex_digits:?} is not hex: {e:?}"));
            blocks.last_mut().unwrap().extend_from_slice(&bytes);
        }
    }
    blocks
}

/// An HSS public key, a message and an HSS signature of it.
pub struct HSSVector {
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
}

/// RFC 8554, Appendix F, Test Case 1: two levels of LMS_SHA256_M32_H5 with
/// LMOTS_SHA256_N32_W8.
pub fn rfc8554_test_case_1() -> HSSVector {
    let mut blocks = rfc_blocks("testcase_1.txt").into_iter();
    let vector = HSSVector {
        pk: blocks.next().unwrap(),
        msg: blocks.next().unwrap(),
        sig: blocks.next().unwrap(),
    };
    assert_eq!(blocks.count(), 0, "testcase_1.txt: expected 3 blocks");
    vector
}

/// A test vector of RFC 9858, Appendix A, 1 to 4: one level. The file's first two blocks are
/// the private key's SEED and I, which nothing here uses.
pub fn rfc9858_test_case(number: usize) -> HSSVector {
    let filename = format!("rfc9858_testcase_{number}.txt");
    let mut blocks = rfc_blocks(&filename).into_iter().skip(2);
    let vector = HSSVector {
        pk: blocks.next().unwrap(),
        msg: blocks.next().unwrap(),
        sig: blocks.next().unwrap(),
    };
    assert_eq!(blocks.count(), 0, "{filename}: expected 5 blocks");
    vector
}

/// The cases of a file in the layout of bc-java's `depth_1.txt`: `Name: value` lines, a case
/// starting at `Depth` and holding one `HSSPublicKey`, one `Message` and its `Signature`s.
/// The `Rand` lines are the entropy the keys were generated from, which nothing here uses.
pub struct DepthCase {
    pub depth: u32,
    pub lms_types: Vec<u32>,
    pub lmots_types: Vec<u32>,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sigs: Vec<Vec<u8>>,
}

/// The LMS and LM-OTS typecodes of each level of a key, from the top.
pub type Levels = Vec<(u32, u32)>;

impl DepthCase {
    pub fn levels(&self) -> Levels {
        assert_eq!(self.lms_types.len(), self.depth as usize);
        assert_eq!(self.lmots_types.len(), self.depth as usize);
        self.lms_types.iter().copied().zip(self.lmots_types.iter().copied()).collect()
    }

    /// The leaf that signed the message: the q at the start of the last LMS signature of `sig`.
    pub fn message_leaf(&self, sig: &[u8]) -> u32 {
        let (lms, lmots) = *self.levels().last().unwrap();
        // A key of the last level's sets, for the length of its signatures. I and T[1], which are
        // what follows L and the typecodes, are as long at every level.
        let mut last = lms.to_be_bytes().to_vec();
        last.extend_from_slice(&lmots.to_be_bytes());
        last.extend_from_slice(&self.pk[12..]);
        let q_at = sig.len() - LMSPublicKey::from_bytes(&last).unwrap().sig_len();
        u32::from_be_bytes(sig[q_at..q_at + 4].try_into().unwrap())
    }
}

/// The keys bc-java signs with, in `bc_java_hss.txt` and in `lms_bc_java_tests.rs`: for each of the
/// four hash functions, h of 5 under every w, h of 10 with w of 4, two levels and three levels with
/// a set of its own at each. The LMS typecodes of a function are five in a row from h of 5, and
/// the LM-OTS typecodes four in a row from w of 1.
pub fn bc_java_levels() -> Vec<Levels> {
    let mut keys = Vec::new();
    for (lms, lmots) in [(5, 1), (10, 5), (15, 9), (20, 13)] {
        for w in 0..4 {
            keys.push(vec![(lms, lmots + w)]);
        }
        keys.push(vec![(lms + 1, lmots + 2)]);
        keys.push(vec![(lms + 1, lmots + 2), (lms, lmots + 3)]);
        keys.push(vec![(lms, lmots + 3), (lms, lmots + 2), (lms, lmots)]);
    }
    keys
}

pub fn depth_cases(filename: &str) -> Vec<DepthCase> {
    parse_depth_cases(filename, &bc_test_data(TEST_DATA_DIR, filename))
}

/// [`depth_cases`] of `contents`, which `filename` names in a failure.
pub fn parse_depth_cases(filename: &str, contents: &str) -> Vec<DepthCase> {
    let mut cases: Vec<DepthCase> = Vec::new();
    for line in contents.lines() {
        let line = line.trim();
        let Some((name, value)) = line.split_once(':') else { continue };
        // `expansion.txt` opens with a heading that ends in a colon.
        if line.starts_with('#') || name == "Running signature test" {
            continue;
        }
        let value = value.trim();
        let bytes = || hex::decode(value).unwrap_or_else(|e| panic!("{filename}: {name}: {e:?}"));
        if name == "Depth" {
            cases.push(DepthCase {
                depth: value.parse().unwrap(),
                lms_types: Vec::new(),
                lmots_types: Vec::new(),
                pk: Vec::new(),
                msg: Vec::new(),
                sigs: Vec::new(),
            });
            continue;
        }
        let case = cases.last_mut().unwrap_or_else(|| panic!("{filename}: {name} before Depth"));
        match name {
            "LMType" => case.lms_types.push(value.parse().unwrap()),
            "LMOtsType" => case.lmots_types.push(value.parse().unwrap()),
            "HSSPublicKey" => case.pk = bytes(),
            "Message" => case.msg = bytes(),
            "Signature" => case.sigs.push(bytes()),
            "Rand" | "SigSize" => {}
            other => panic!("{filename}: unknown field {other}"),
        }
    }
    cases
}
