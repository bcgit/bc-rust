//! NIST CAVP CTR_DRBG vectors (`drbgtestvectors.zip`, CAVS 14.3, 2013-04-02), from
//! `bc-test-data/crypto/cavp/drbg/` (the copies there have LF line endings where the zip has
//! CRLF; the content is otherwise identical): `drbgvectors_no_reseed/CTR_DRBG.rsp` (instantiate,
//! two generates) and `drbgvectors_pr_false/CTR_DRBG.rsp` (instantiate, reseed, two generates),
//! the AES-128, AES-192 and AES-256 sections, with (`use df`) and without (`no df`) the derivation
//! function, with and without a personalization string and additional input. The second
//! generate's output is `ReturnedBits`. `drbgvectors_pr_true/CTR_DRBG.rsp` (instantiate, two
//! generates, each after a reseed) goes through a `ReseedingDRBG`. The Triple-DES sections are
//! skipped: the crate implements CTR_DRBG over AES only.
//!
//! A missing `bc-test-data` checkout fails these tests.

mod cavp_drbg_common;

use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_rng::{
    CTRDRBG_AES128, CTRDRBG_AES128_NoDF, CTRDRBG_AES192, CTRDRBG_AES192_NoDF, CTRDRBG_AES256,
    CTRDRBG_AES256_NoDF,
};
use cavp_drbg_common::{Record, check_file, run, run_prediction_resistance};

const SECTIONS: [(&str, fn(&Record) -> Vec<u8>); 6] = [
    ("AES-128 use df", |r| run::<CTRDRBG_AES128>(r, SecurityStrength::_128bit)),
    ("AES-192 use df", |r| run::<CTRDRBG_AES192>(r, SecurityStrength::_192bit)),
    ("AES-256 use df", |r| run::<CTRDRBG_AES256>(r, SecurityStrength::_256bit)),
    ("AES-128 no df", |r| run::<CTRDRBG_AES128_NoDF>(r, SecurityStrength::_128bit)),
    ("AES-192 no df", |r| run::<CTRDRBG_AES192_NoDF>(r, SecurityStrength::_192bit)),
    ("AES-256 no df", |r| run::<CTRDRBG_AES256_NoDF>(r, SecurityStrength::_256bit)),
];

#[test]
fn cavp_ctr_drbg_no_reseed() {
    check_file("drbgvectors_no_reseed", "CTR_DRBG.rsp", &SECTIONS);
}

#[test]
fn cavp_ctr_drbg_pr_false() {
    check_file("drbgvectors_pr_false", "CTR_DRBG.rsp", &SECTIONS);
}

#[test]
fn cavp_ctr_drbg_pr_true() {
    check_file(
        "drbgvectors_pr_true",
        "CTR_DRBG.rsp",
        &[
            ("AES-128 use df", run_prediction_resistance::<CTRDRBG_AES128>),
            ("AES-192 use df", run_prediction_resistance::<CTRDRBG_AES192>),
            ("AES-256 use df", run_prediction_resistance::<CTRDRBG_AES256>),
            ("AES-128 no df", run_prediction_resistance::<CTRDRBG_AES128_NoDF>),
            ("AES-192 no df", run_prediction_resistance::<CTRDRBG_AES192_NoDF>),
            ("AES-256 no df", run_prediction_resistance::<CTRDRBG_AES256_NoDF>),
        ],
    );
}
