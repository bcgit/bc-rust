//! The `fips` feature's self-test types: the status encoding, the cell's runs and re-runs on one
//! and on several threads, and the algorithm names. Run with
//! `cargo test -p bouncycastle-core --features fips`.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm,
};

const STATUSES: [SelfTestStatus; 4] = [
    SelfTestStatus::NotRun,
    SelfTestStatus::Running,
    SelfTestStatus::Passed,
    SelfTestStatus::Failed,
];

#[test]
fn status_u8_encoding_round_trips_and_rejects_other_values() {
    for (i, status) in STATUSES.iter().enumerate() {
        assert_eq!(status.as_u8(), i as u8);
        assert_eq!(SelfTestStatus::from_u8(i as u8), Some(*status));
    }
    for value in 4..=u8::MAX {
        assert_eq!(SelfTestStatus::from_u8(value), None);
    }
}

#[test]
fn status_cell_starts_not_run_and_passes_when_the_kat_does() {
    static CELL: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AES);
    assert_eq!(CELL.get(), SelfTestStatus::NotRun);
    let mut seen = None;
    assert_eq!(
        CELL.run(|| {
            seen = Some(CELL.get());
            true
        }),
        Ok(())
    );
    assert_eq!(seen, Some(SelfTestStatus::Running), "Running while the KAT runs");
    assert_eq!(CELL.get(), SelfTestStatus::Passed);
    // A re-run from Passed runs the KAT again, reading Passed throughout.
    let mut seen = None;
    assert_eq!(
        CELL.run(|| {
            seen = Some(CELL.get());
            true
        }),
        Ok(())
    );
    assert_eq!(seen, Some(SelfTestStatus::Passed), "a re-run keeps the algorithm available");
    assert_eq!(CELL.get(), SelfTestStatus::Passed);
}

#[test]
fn status_cell_run_overlapping_another_waits_for_it_and_reports_its_result() {
    static CELL: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::TDES);
    let (started, wait_started) = std::sync::mpsc::channel();
    let first = std::thread::spawn(move || {
        CELL.run(|| {
            started.send(()).unwrap();
            // Long enough for the second call to arrive while this run is in progress.
            std::thread::sleep(std::time::Duration::from_millis(200));
            true
        })
    });
    wait_started.recv().unwrap();
    assert_eq!(CELL.get(), SelfTestStatus::Running);
    assert_eq!(CELL.run(|| unreachable!("the run in progress answers for this call")), Ok(()));
    assert_eq!(first.join().unwrap(), Ok(()));
    assert_eq!(CELL.get(), SelfTestStatus::Passed);

    // Likewise for a re-run, which reads Passed while it runs.
    let (started, wait_started) = std::sync::mpsc::channel();
    let rerun = std::thread::spawn(move || {
        CELL.run(|| {
            started.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
            true
        })
    });
    wait_started.recv().unwrap();
    assert_eq!(CELL.get(), SelfTestStatus::Passed);
    assert_eq!(CELL.run(|| unreachable!("the re-run in progress answers for this call")), Ok(()));
    assert_eq!(rerun.join().unwrap(), Ok(()));
}

#[test]
fn pre_operational_cell_re_run_reads_running_and_holds_its_waiters() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::channel;

    static CELL: SelfTestStatusCell =
        SelfTestStatusCell::new_pre_operational(SelfTestedAlgorithm::SoftwareIntegrity);
    static RELEASED: AtomicBool = AtomicBool::new(false);

    // Nothing to wait for before the first run.
    assert_eq!(
        CELL.wait(),
        Err(SelfTestError::NotPassed(
            SelfTestedAlgorithm::SoftwareIntegrity,
            SelfTestStatus::NotRun
        ))
    );
    assert_eq!(CELL.run(|| CELL.get() == SelfTestStatus::Running), Ok(()));
    assert_eq!(CELL.get(), SelfTestStatus::Passed);
    assert_eq!(CELL.wait(), Ok(()));

    let (started, wait_started) = channel();
    let (release, wait_release) = channel::<()>();
    let rerun = std::thread::spawn(move || {
        CELL.run(|| {
            started.send(()).unwrap();
            wait_release.recv().unwrap();
            true
        })
    });
    wait_started.recv().unwrap();
    assert_eq!(CELL.get(), SelfTestStatus::Running);

    // A gate's wait and an overlapping run both return only once the re-run has ended.
    let waiters = [
        std::thread::spawn(|| (CELL.wait(), RELEASED.load(Ordering::SeqCst))),
        std::thread::spawn(|| {
            let result = CELL.run(|| unreachable!("the re-run in progress answers for this call"));
            (result, RELEASED.load(Ordering::SeqCst))
        }),
    ];
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(waiters.iter().all(|waiter| !waiter.is_finished()));
    assert_eq!(CELL.get(), SelfTestStatus::Running);
    RELEASED.store(true, Ordering::SeqCst);
    release.send(()).unwrap();
    for waiter in waiters {
        assert_eq!(waiter.join().unwrap(), (Ok(()), true));
    }
    assert_eq!(rerun.join().unwrap(), Ok(()));
    assert_eq!(CELL.get(), SelfTestStatus::Passed);
}

#[test]
fn cast_cell_wait_does_not_wait_for_a_re_run() {
    static CELL: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AsconHash);
    assert_eq!(CELL.run(|| true), Ok(()));
    assert_eq!(CELL.run(|| CELL.get() == SelfTestStatus::Passed && CELL.wait() == Ok(())), Ok(()));
}

#[test]
fn status_cell_pass_on_one_thread_is_seen_on_another() {
    static CELL: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::AES);
    std::thread::spawn(|| CELL.run(|| true)).join().unwrap().unwrap();
    assert_eq!(CELL.get(), SelfTestStatus::Passed);
}

#[test]
fn algorithms_run_in_order_and_have_their_ig_names() {
    assert_eq!(
        SelfTestedAlgorithm::ALL,
        [
            SelfTestedAlgorithm::SHA1,
            SelfTestedAlgorithm::SHA256,
            SelfTestedAlgorithm::SHA512,
            SelfTestedAlgorithm::HMAC,
            SelfTestedAlgorithm::SoftwareIntegrity,
            SelfTestedAlgorithm::ModuleIntegrity,
            SelfTestedAlgorithm::SHA3,
            SelfTestedAlgorithm::AES,
            SelfTestedAlgorithm::TDES,
            SelfTestedAlgorithm::AsconHash,
            SelfTestedAlgorithm::AsconAEAD,
            SelfTestedAlgorithm::HKDF,
            SelfTestedAlgorithm::ConcatKDF,
            SelfTestedAlgorithm::X963KDF,
            SelfTestedAlgorithm::PBKDF2,
            SelfTestedAlgorithm::KBKDF,
            SelfTestedAlgorithm::Hash_DRBG,
            SelfTestedAlgorithm::HMAC_DRBG,
            SelfTestedAlgorithm::CTR_DRBG,
            SelfTestedAlgorithm::ECDSA,
            SelfTestedAlgorithm::Ed25519,
            SelfTestedAlgorithm::Ed448,
            SelfTestedAlgorithm::ECC_CDH,
            SelfTestedAlgorithm::RSA,
            SelfTestedAlgorithm::SLHDSA,
            SelfTestedAlgorithm::LMS,
            SelfTestedAlgorithm::MLKEM,
            SelfTestedAlgorithm::MLKEMLowMemory,
            SelfTestedAlgorithm::MLDSA,
            SelfTestedAlgorithm::MLDSALowMemory,
        ]
    );
    assert_eq!(SelfTestedAlgorithm::SHA1.name(), "SHA-1");
    assert_eq!(SelfTestedAlgorithm::SHA256.name(), "SHA-256");
    assert_eq!(SelfTestedAlgorithm::SHA512.name(), "SHA-512");
    assert_eq!(SelfTestedAlgorithm::HMAC.name(), "HMAC");
    assert_eq!(SelfTestedAlgorithm::SoftwareIntegrity.name(), "software integrity");
    assert_eq!(SelfTestedAlgorithm::ModuleIntegrity.name(), "module integrity");
    assert_eq!(SelfTestedAlgorithm::SHA3.name(), "SHA-3");
    assert_eq!(SelfTestedAlgorithm::AES.name(), "AES");
    assert_eq!(SelfTestedAlgorithm::TDES.name(), "Triple-DES");
    assert_eq!(SelfTestedAlgorithm::AsconHash.name(), "Ascon-Hash256");
    assert_eq!(SelfTestedAlgorithm::AsconAEAD.name(), "Ascon-AEAD128");
    assert_eq!(SelfTestedAlgorithm::HKDF.name(), "HKDF");
    assert_eq!(SelfTestedAlgorithm::ConcatKDF.name(), "one-step KDF");
    assert_eq!(SelfTestedAlgorithm::X963KDF.name(), "ANSI X9.63 KDF");
    assert_eq!(SelfTestedAlgorithm::PBKDF2.name(), "PBKDF2");
    assert_eq!(SelfTestedAlgorithm::KBKDF.name(), "KBKDF");
    assert_eq!(SelfTestedAlgorithm::Hash_DRBG.name(), "Hash_DRBG");
    assert_eq!(SelfTestedAlgorithm::HMAC_DRBG.name(), "HMAC_DRBG");
    assert_eq!(SelfTestedAlgorithm::CTR_DRBG.name(), "CTR_DRBG");
    assert_eq!(SelfTestedAlgorithm::ECDSA.name(), "ECDSA");
    assert_eq!(SelfTestedAlgorithm::Ed25519.name(), "Ed25519");
    assert_eq!(SelfTestedAlgorithm::Ed448.name(), "Ed448");
    assert_eq!(SelfTestedAlgorithm::ECC_CDH.name(), "ECC CDH");
    assert_eq!(SelfTestedAlgorithm::RSA.name(), "RSA");
    assert_eq!(SelfTestedAlgorithm::SLHDSA.name(), "SLH-DSA");
    assert_eq!(SelfTestedAlgorithm::LMS.name(), "LMS");
    assert_eq!(SelfTestedAlgorithm::MLKEM.name(), "ML-KEM");
    assert_eq!(SelfTestedAlgorithm::MLKEMLowMemory.name(), "ML-KEM (low-memory)");
    assert_eq!(SelfTestedAlgorithm::MLDSA.name(), "ML-DSA");
    assert_eq!(SelfTestedAlgorithm::MLDSALowMemory.name(), "ML-DSA (low-memory)");
}

// What a gate refuses with after each error: `Failed` for a mismatch, and otherwise the status
// in the error, whichever it is.
#[test]
fn an_errors_status_is_failed_for_a_mismatch_and_its_own_otherwise() {
    let algorithm = SelfTestedAlgorithm::AES;
    assert_eq!(SelfTestError::KnownAnswerMismatch(algorithm).status(), SelfTestStatus::Failed);
    for status in [SelfTestStatus::NotRun, SelfTestStatus::Running, SelfTestStatus::Failed] {
        assert_eq!(SelfTestError::NotPassed(algorithm, status).status(), status);
    }
}

#[test]
fn errors_carry_algorithm_and_status() {
    let e = SelfTestError::NotPassed(SelfTestedAlgorithm::AES, SelfTestStatus::Failed);
    assert_ne!(e, SelfTestError::NotPassed(SelfTestedAlgorithm::AES, SelfTestStatus::NotRun));
    assert_ne!(e, SelfTestError::NotPassed(SelfTestedAlgorithm::TDES, SelfTestStatus::Failed));
    assert_ne!(e, SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::AES));
    assert_ne!(
        SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::NotRun),
        SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed)
    );
}
