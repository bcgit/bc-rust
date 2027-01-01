//! NIST CAVP HMAC_DRBG vectors (`drbgtestvectors.zip`, CAVS 14.3, 2013-04-02), from
//! `bc-test-data/crypto/cavp/drbg/` (the copies there have LF line endings where the zip has
//! CRLF; the content is otherwise identical and the parser trims): `drbgvectors_no_reseed/HMAC_DRBG.rsp` (instantiate, two
//! generates) and `drbgvectors_pr_false/HMAC_DRBG.rsp` (instantiate, reseed, two generates), the
//! SHA-256 and SHA-512 sections, with and without a personalization string and additional input.
//! The second generate's output is `ReturnedBits`. `drbgvectors_pr_true/HMAC_DRBG.rsp`
//! (instantiate, two generates, each after a reseed) goes through a `ReseedingDRBG`. The other
//! hashes' sections are skipped: SHA-256 and SHA-512 are the two the crate implements.
//!
//! A missing `bc-test-data` checkout fails these tests.

mod cavp_drbg_common;

use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_rng::{HMACDRBG_SHA256, HMACDRBG_SHA512};
use cavp_drbg_common::{Record, check_file, run, run_prediction_resistance};

const SECTIONS: [(&str, fn(&Record) -> Vec<u8>); 2] = [
    ("SHA-256", |r| run::<HMACDRBG_SHA256>(r, SecurityStrength::_128bit)),
    ("SHA-512", |r| run::<HMACDRBG_SHA512>(r, SecurityStrength::_256bit)),
];

#[test]
fn cavp_hmac_drbg_no_reseed() {
    check_file("drbgvectors_no_reseed", "HMAC_DRBG.rsp", &SECTIONS);
}

#[test]
fn cavp_hmac_drbg_pr_false() {
    check_file("drbgvectors_pr_false", "HMAC_DRBG.rsp", &SECTIONS);
}

#[test]
fn cavp_hmac_drbg_pr_true() {
    check_file(
        "drbgvectors_pr_true",
        "HMAC_DRBG.rsp",
        &[
            ("SHA-256", run_prediction_resistance::<HMACDRBG_SHA256>),
            ("SHA-512", run_prediction_resistance::<HMACDRBG_SHA512>),
        ],
    );
}
