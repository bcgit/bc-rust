//! The pre-operational self-tests alone: `pre_operational_self_tests()` runs the software
//! integrity test and the module integrity check, where the build has them, with the SHA-512 and
//! HMAC self-tests they are built on, and no other CAST; each of those still runs at the first
//! use of its algorithm, and only that one. One test, since the statuses are process-global.
//!
//! Empty with `--cfg bouncycastle_fips_integrity`: a test binary's slot is never written, so its
//! integrity test fails (`integrity_unwritten_slot_tests`). The passing run of that test through
//! this call is the installed `bc-rust` and `bc-rust-fips` of `cli` and `cli-fips`.

#![cfg(not(bouncycastle_fips_integrity))]

use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha3::SHA3_256;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests,
    pre_operational_self_tests, self_test_status,
};

/// The self-tests of this build whose status is `Passed`, in `SELF_TESTED`'s order; every other
/// one must not have run.
fn passed() -> Vec<SelfTestedAlgorithm> {
    let (passed, rest): (Vec<_>, Vec<_>) =
        SELF_TESTED.iter().copied().partition(|a| self_test_status(*a) == SelfTestStatus::Passed);
    for algorithm in rest {
        assert_eq!(self_test_status(algorithm), SelfTestStatus::NotRun, "{algorithm:?}");
    }
    passed
}

#[test]
fn only_the_pre_operational_tests_run_and_each_cast_at_first_use() {
    assert_eq!(passed(), []);

    // With `--cfg bouncycastle_fips_validated` the module integrity check runs, over
    // HMAC-SHA-512, whose gates run the SHA-512 and HMAC self-tests; with neither `cfg` there is
    // no pre-operational self-test, and nothing runs.
    let pre_operational: &[SelfTestedAlgorithm] =
        if SELF_TESTED.contains(&SelfTestedAlgorithm::ModuleIntegrity) {
            &[
                SelfTestedAlgorithm::SHA512,
                SelfTestedAlgorithm::HMAC,
                SelfTestedAlgorithm::ModuleIntegrity,
            ]
        } else {
            &[]
        };
    assert_eq!(pre_operational_self_tests(), Ok(()));
    assert_eq!(passed(), pre_operational);
    assert_eq!(pre_operational_self_tests(), Ok(()), "a second call is a no-op");
    assert_eq!(passed(), pre_operational);

    // The first use of an algorithm still runs its CAST, and only that one.
    let _ = SHA3_256::hash_out(b"abc", &mut [0u8; 32]);
    let mut with_sha3 = pre_operational.to_vec();
    with_sha3.push(SelfTestedAlgorithm::SHA3);
    assert_eq!(passed(), with_sha3);

    // And power-on runs the rest.
    assert_eq!(power_on_self_tests(), Ok(()));
    assert_eq!(passed(), SELF_TESTED);
}
