//! The module error state and the panic path of `SelfTestStatusCell::run`, in a test binary of
//! their own and in one test, because the error state is process-global and permanent. Run with
//! `cargo test -p bouncycastle-core --features fips`.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, assert_operational,
    assert_service_operational, check_operational, enter_error_state, error_state,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

static AES: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AES);
static TDES: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::TDES);
/// A second AES cell, never run, standing in for a third algorithm.
static NEVER_RUN: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AES);

#[test]
fn a_failure_enters_the_error_state_for_every_cell_for_good() {
    assert_eq!(error_state(), None);
    // The check an existing key or worker makes: nothing to refuse yet.
    assert_operational(SelfTestedAlgorithm::AES);
    // The same check for a service with no self-test of its own, in its two forms.
    assert_service_operational("SM3");
    assert_eq!(check_operational(), Ok(()));
    assert_eq!(AES.run(|| true), Ok(()));

    // A KAT that panics is recorded as a failure of its algorithm, not left Running.
    let panicked = catch_unwind(AssertUnwindSafe(|| TDES.run(|| panic!("faulty KAT"))));
    assert!(panicked.is_err());
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    // Every cell reads Failed, including one that passed and one never run.
    for cell in [&AES, &TDES, &NEVER_RUN] {
        assert_eq!(cell.get(), SelfTestStatus::Failed);
    }

    // The check now refuses every algorithm, whichever one failed, and says which failed.
    for algorithm in SelfTestedAlgorithm::ALL {
        let refused = catch_unwind(|| assert_operational(algorithm)).unwrap_err();
        let message = refused.downcast_ref::<String>().expect("a formatted panic message");
        assert_eq!(
            *message,
            format!(
                "{} cannot be used: the module is in the FIPS 140-3 error state since the \
                 Triple-DES self-test failed",
                algorithm.name()
            )
        );
    }

    // So is a service with no self-test: by a panic that names it and the cause, or by the
    // status for a caller that returns it.
    let refused = catch_unwind(|| assert_service_operational("SM3")).unwrap_err();
    assert_eq!(
        *refused.downcast_ref::<String>().expect("a formatted panic message"),
        "SM3 cannot be used: the module is in the FIPS 140-3 error state since the Triple-DES \
         self-test failed"
    );
    assert_eq!(check_operational(), Err(SelfTestStatus::Failed));

    // No cell runs its KAT again.
    for (cell, algorithm) in [
        (&AES, SelfTestedAlgorithm::AES),
        (&TDES, SelfTestedAlgorithm::TDES),
        (&NEVER_RUN, SelfTestedAlgorithm::AES),
    ] {
        assert_eq!(
            cell.run(|| unreachable!("no KAT runs in the error state")),
            Err(SelfTestError::NotPassed(algorithm, SelfTestStatus::Failed))
        );
    }

    // A later failure changes nothing: the first cause is the one reported, on any thread.
    enter_error_state(SelfTestedAlgorithm::AES);
    std::thread::spawn(|| enter_error_state(SelfTestedAlgorithm::AES)).join().unwrap();
    assert_eq!(std::thread::spawn(error_state).join().unwrap(), Some(SelfTestedAlgorithm::TDES));
}
