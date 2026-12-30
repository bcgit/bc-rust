//! NIST CAVP Hash_DRBG vectors (`drbgtestvectors.zip`, CAVS 14.3, 2013-04-02), from
//! `bc-test-data/crypto/cavp/drbg/` (the copies there have LF line endings where the zip has
//! CRLF; the content is otherwise identical and the parser trims): `drbgvectors_no_reseed/Hash_DRBG.rsp` (instantiate, two
//! generates) and `drbgvectors_pr_false/Hash_DRBG.rsp` (instantiate, reseed, two generates), the
//! SHA-256 and SHA-512 sections, with and without a personalization string and additional input.
//! The second generate's output is `ReturnedBits`. `drbgvectors_pr_true` is not read: the DRBG
//! does not support prediction resistance. The other hashes' sections are skipped: SHA-256 and
//! SHA-512 are the two the crate implements.
//!
//! A missing `bc-test-data` checkout fails these tests.

mod cavp_drbg_common;

use bouncycastle_rng::{HashDRBG_SHA256, HashDRBG_SHA512};
use cavp_drbg_common::check_file;

#[test]
fn cavp_hash_drbg_no_reseed() {
    check_file::<HashDRBG_SHA256, HashDRBG_SHA512>("drbgvectors_no_reseed", "Hash_DRBG.rsp");
}

#[test]
fn cavp_hash_drbg_pr_false() {
    check_file::<HashDRBG_SHA256, HashDRBG_SHA512>("drbgvectors_pr_false", "Hash_DRBG.rsp");
}
