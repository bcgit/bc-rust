//! A real known-answer mismatch at power-on: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="<algorithm>"'` that algorithm's compiled-in known
//! answer is wrong, so `power_on_self_tests()` reports the mismatch itself, naming the
//! algorithm, and leaves the module in the error state. Nothing here calls `enter_error_state`.
//! Empty without that `cfg`; run it, for each of `sha256`, `sha512`, `aes`, `pbkdf2`, `kbkdf`,
//! `hash_drbg`, `hmac_drbg`, `ctr_drbg`, `ecdsa`, `ed25519`, `ed448`, `rsa`, `slhdsa`, `lms`,
//! `mlkem`, `mlkem_lowmemory`, `mldsa` and `mldsa_lowmemory`, with
//! `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="aes"' cargo test -p bouncycastle-fips --test
//! corrupt_kat_tests`. Its own test binary, as the error state is process-global and permanent.

#![cfg(any(
    bouncycastle_fips_corrupt_kat = "sha256",
    bouncycastle_fips_corrupt_kat = "sha512",
    bouncycastle_fips_corrupt_kat = "aes",
    bouncycastle_fips_corrupt_kat = "pbkdf2",
    bouncycastle_fips_corrupt_kat = "kbkdf",
    bouncycastle_fips_corrupt_kat = "hash_drbg",
    bouncycastle_fips_corrupt_kat = "hmac_drbg",
    bouncycastle_fips_corrupt_kat = "ctr_drbg",
    bouncycastle_fips_corrupt_kat = "ecdsa",
    bouncycastle_fips_corrupt_kat = "ed25519",
    bouncycastle_fips_corrupt_kat = "ed448",
    bouncycastle_fips_corrupt_kat = "rsa",
    bouncycastle_fips_corrupt_kat = "slhdsa",
    bouncycastle_fips_corrupt_kat = "lms",
    bouncycastle_fips_corrupt_kat = "mlkem",
    bouncycastle_fips_corrupt_kat = "mlkem_lowmemory",
    bouncycastle_fips_corrupt_kat = "mldsa",
    bouncycastle_fips_corrupt_kat = "mldsa_lowmemory"
))]

use bouncycastle_core::fips::error_state;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestError, SelfTestStatus, SelfTestedAlgorithm, power_on_self_tests,
    run_self_tests, self_test_status, toolchain,
};

/// The algorithm whose known answer this build corrupts, and the cfg's value for it. With more
/// than one value given, the first in the order the self-tests run.
fn corrupted() -> (SelfTestedAlgorithm, &'static str) {
    if cfg!(bouncycastle_fips_corrupt_kat = "sha256") {
        (SelfTestedAlgorithm::SHA256, "sha256")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "sha512") {
        (SelfTestedAlgorithm::SHA512, "sha512")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "aes") {
        (SelfTestedAlgorithm::AES, "aes")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "pbkdf2") {
        (SelfTestedAlgorithm::PBKDF2, "pbkdf2")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "kbkdf") {
        (SelfTestedAlgorithm::KBKDF, "kbkdf")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "hash_drbg") {
        (SelfTestedAlgorithm::Hash_DRBG, "hash_drbg")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "hmac_drbg") {
        (SelfTestedAlgorithm::HMAC_DRBG, "hmac_drbg")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "ctr_drbg") {
        (SelfTestedAlgorithm::CTR_DRBG, "ctr_drbg")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "ecdsa") {
        (SelfTestedAlgorithm::ECDSA, "ecdsa")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "ed25519") {
        (SelfTestedAlgorithm::Ed25519, "ed25519")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "ed448") {
        (SelfTestedAlgorithm::Ed448, "ed448")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "rsa") {
        (SelfTestedAlgorithm::RSA, "rsa")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "slhdsa") {
        (SelfTestedAlgorithm::SLHDSA, "slhdsa")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "lms") {
        (SelfTestedAlgorithm::LMS, "lms")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "mlkem") {
        (SelfTestedAlgorithm::MLKEM, "mlkem")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "mlkem_lowmemory") {
        (SelfTestedAlgorithm::MLKEMLowMemory, "mlkem_lowmemory")
    } else if cfg!(bouncycastle_fips_corrupt_kat = "mldsa") {
        (SelfTestedAlgorithm::MLDSA, "mldsa")
    } else {
        (SelfTestedAlgorithm::MLDSALowMemory, "mldsa_lowmemory")
    }
}

#[test]
fn power_on_reports_the_mismatch_and_the_module_stays_in_the_error_state() {
    let (algorithm, name) = corrupted();
    // The build says what it is.
    assert!(toolchain().fips_corrupt_kat.contains(&name), "{:?}", toolchain().fips_corrupt_kat);
    assert_eq!(error_state(), None);

    assert_eq!(power_on_self_tests(), Err(SelfTestError::KnownAnswerMismatch(algorithm)));
    assert_eq!(error_state(), Some(algorithm));
    // Every algorithm reads Failed, those that passed before the mismatch included, and neither
    // entry point runs anything more.
    for tested in SELF_TESTED {
        assert_eq!(self_test_status(*tested), SelfTestStatus::Failed, "{}", tested.name());
    }
    assert!(matches!(
        power_on_self_tests(),
        Err(SelfTestError::NotPassed(_, SelfTestStatus::Failed))
    ));
    assert!(matches!(run_self_tests(), Err(SelfTestError::NotPassed(_, SelfTestStatus::Failed))));
}
