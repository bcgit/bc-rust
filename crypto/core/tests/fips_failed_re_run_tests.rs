//! A pre-operational self-test that fails when it runs again, in a test binary of its own
//! because the error state it enters is process-global and permanent. Run with
//! `cargo test -p bouncycastle-core --features fips`.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state,
};

static INTEGRITY: SelfTestStatusCell =
    SelfTestStatusCell::new_pre_operational(SelfTestedAlgorithm::SoftwareIntegrity);
static AES: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AES);

#[test]
fn a_failed_re_run_refuses_its_waiters_and_stops_the_module() {
    const FAILED: SelfTestError =
        SelfTestError::NotPassed(SelfTestedAlgorithm::SoftwareIntegrity, SelfTestStatus::Failed);
    assert_eq!(INTEGRITY.run(|| true), Ok(()));
    assert_eq!(AES.run(|| true), Ok(()));

    let (started, wait_started) = std::sync::mpsc::channel();
    let (release, wait_release) = std::sync::mpsc::channel::<()>();
    let rerun = std::thread::spawn(move || {
        INTEGRITY.run(|| {
            started.send(()).unwrap();
            wait_release.recv().unwrap();
            false
        })
    });
    wait_started.recv().unwrap();
    assert_eq!(INTEGRITY.get(), SelfTestStatus::Running);
    // Another algorithm's cell is its own: what holds its services is its gate.
    assert_eq!(AES.get(), SelfTestStatus::Passed);

    let waiter = std::thread::spawn(|| INTEGRITY.wait());
    let overlapping =
        std::thread::spawn(|| INTEGRITY.run(|| unreachable!("the re-run answers for this call")));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!waiter.is_finished() && !overlapping.is_finished());
    release.send(()).unwrap();

    assert_eq!(waiter.join().unwrap(), Err(FAILED));
    assert_eq!(overlapping.join().unwrap(), Err(FAILED));
    assert_eq!(
        rerun.join().unwrap(),
        Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::SoftwareIntegrity))
    );
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::SoftwareIntegrity));
    assert_eq!(INTEGRITY.get(), SelfTestStatus::Failed);
    assert_eq!(AES.get(), SelfTestStatus::Failed);
    assert_eq!(INTEGRITY.wait(), Err(FAILED));
}
