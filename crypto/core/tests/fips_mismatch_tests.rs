//! A known-answer test that returns `false`, in a test binary of its own because the error state
//! it enters is process-global and permanent. Run with
//! `cargo test -p bouncycastle-core --features fips`.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state,
};

static AES: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AES);
static TDES: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::TDES);

#[test]
fn a_wrong_answer_fails_its_algorithm_and_stops_the_module() {
    assert_eq!(AES.run(|| true), Ok(()));
    let (started, wait_started) = std::sync::mpsc::channel();
    let failing = std::thread::spawn(move || {
        TDES.run(|| {
            started.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
            false
        })
    });
    wait_started.recv().unwrap();
    // A call overlapping the failing run waits for it and reports the failure, without a KAT.
    assert_eq!(
        TDES.run(|| unreachable!("the run in progress answers for this call")),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::TDES, SelfTestStatus::Failed))
    );
    assert_eq!(
        failing.join().unwrap(),
        Err(SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::TDES))
    );
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(TDES.get(), SelfTestStatus::Failed);
    // AES had passed; the module error state stops it too.
    assert_eq!(AES.get(), SelfTestStatus::Failed);
}
