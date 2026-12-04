//! Before and after the power-on self-tests: nothing has run at first, power-on and the on-demand
//! re-run pass, and a second power-on is a no-op. One test, since the statuses are process-global.

use bouncycastle_fips::{
    SELF_TESTED, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests, run_self_tests,
    self_test_status,
};

fn all(status: SelfTestStatus) -> bool {
    SELF_TESTED.iter().all(|a| self_test_status(*a) == status)
}

/// The algorithms this build does not self-test, which always report `NotRun`.
fn not_self_tested() -> impl Iterator<Item = SelfTestedAlgorithm> {
    SelfTestedAlgorithm::ALL.into_iter().filter(|a| !SELF_TESTED.contains(a))
}

#[test]
fn power_on_then_re_runs_pass() {
    assert!(all(SelfTestStatus::NotRun));

    assert_eq!(power_on_self_tests(), Ok(()));
    assert!(all(SelfTestStatus::Passed));
    assert_eq!(power_on_self_tests(), Ok(()), "a second call is a no-op");
    for _ in 0..3 {
        assert_eq!(run_self_tests(), Ok(()));
        assert!(all(SelfTestStatus::Passed));
    }
    for algorithm in not_self_tested() {
        assert_eq!(self_test_status(algorithm), SelfTestStatus::NotRun, "{algorithm:?}");
    }
}
