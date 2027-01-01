//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for HMAC_DRBG, and the status that
//! gates every HMAC_DRBG on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the HMAC_DRBG one and nothing else. FIPS 140-3 IG 10.3.A Resolution 6 asks for
//! "separate CASTs for each implemented DRBG algorithm (e.g. separate tests for HMAC_DRBG, CTR_DRBG
//! and HASH_DRBG)", so Hash_DRBG's, in `hash_drbg_self_test`, does not cover this one. What it asks
//! of each is there: here too the known answers are two CAVP records, one that instantiates,
//! reseeds and generates in one sweep, and one with prediction resistance, through a
//! `ReseedingDRBG`. The one CAST, over SHA-256 at 128 bits, a strength available in normal
//! operation (SP 800-90A Rev. 1 Section 11.3.2), gates the HMAC_DRBG over SHA-256 and over SHA-512:
//! it tests the DRBG's own construction, and HMAC and each hash have their own CASTs.
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KAT`] and [`KAT_PR`]); no file is read. Copied from, and checked
//! against, the NIST CAVP DRBG test vectors (`drbgtestvectors.zip`, from
//! <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators>),
//! file `drbgvectors_pr_false.zip` / `HMAC_DRBG.rsp`, `[SHA-256]`, `[PredictionResistance =
//! False]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0`, in the
//! first of the four groups with those headers, so that every input of the three functions is
//! exercised: instantiate, reseed, generate twice, and the second output is `ReturnedBits`. With
//! prediction resistance, `drbgvectors_pr_true.zip` / `HMAC_DRBG.rsp`, the first group with the
//! same headers but `[PredictionResistance = True]`, `COUNT = 0`: instantiate, and two requests,
//! with a reseed before each.
//!
//! # How the KAT reaches HMAC_DRBG before it is available
//!
//! The KATs drive the same [`SP800_90A_DRBG`](crate::SP800_90A_DRBG) and
//! [`ReseedingDRBG`](crate::ReseedingDRBG) methods an application would, on `HMACDRBG_SHA256`, made
//! through the crate-private `new_uninitialized_ungated`, which skips the gate. They key HMAC and
//! hash with SHA-256 through `bouncycastle-digest`'s public, gated types, since this crate cannot
//! reach that one's ungated ones; so [`hmac_drbg_self_test`] runs the SHA-256 and HMAC self-tests
//! first if they have not passed, and reports a failure of one as its own. If another thread puts
//! the module in the error state while the KAT runs, the KAT's next HMAC or generate panics; the
//! status is `Failed` either way, and the panic propagates out of [`hmac_drbg_self_test`] and out
//! of whichever constructor started the run.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`hmac_drbg_self_test`] can move it to `Passed`, and
//! only by producing the known answer. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! An HMAC_DRBG can be created only while the status reads `Passed` ([`require_passed`]). The
//! first one asked for before any run starts the self-test itself, so the CAST still runs before
//! the first use of HMAC_DRBG, and one asked for during the first run waits for it. The
//! constructors are infallible, so a refusal panics. A re-run reads `Passed` while it runs (IG
//! 10.3.E Resolution 5), so DRBGs stay available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state, opaque,
};
use bouncycastle_digest::hmac;
use bouncycastle_digest::sha2::{sha256_self_test, sha256_self_test_status};

use crate::HMACDRBG_SHA256;
use crate::hash_drbg_self_test::{DrbgKat, Kats, PredictionResistanceKat};

/// The HMAC_DRBG self-test status. Only [`hmac_drbg_self_test`] runs it, so only the HMAC_DRBG KAT
/// can make it `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::HMAC_DRBG);

/// CAVP `drbgvectors_pr_false/HMAC_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`,
/// `[AdditionalInputLen = 256]`, `COUNT = 0` of the first such group, in the file's order:
/// `EntropyInput`, `Nonce`, `PersonalizationString`, `EntropyInputReseed`, `AdditionalInputReseed`,
/// the two `AdditionalInput`s and `ReturnedBits`.
const KAT: DrbgKat = DrbgKat {
    entropy: [
        0xcd, 0xb0, 0xd9, 0x11, 0x7c, 0xc6, 0xdb, 0xc9, //
        0xef, 0x9d, 0xcb, 0x06, 0xa9, 0x75, 0x79, 0x84, //
        0x1d, 0x72, 0xdc, 0x18, 0xb2, 0xd4, 0x6a, 0x1c, //
        0xb6, 0x1e, 0x31, 0x40, 0x12, 0xbd, 0xf4, 0x16,
    ],
    nonce: [
        0xd0, 0xc0, 0xd0, 0x1d, 0x15, 0x60, 0x16, 0xd0, //
        0xeb, 0x6b, 0x7e, 0x9c, 0x7c, 0x3c, 0x8d, 0xa8,
    ],
    perso: [
        0x6f, 0x0f, 0xb9, 0xea, 0xb3, 0xf9, 0xea, 0x7a, //
        0xb0, 0xa7, 0x19, 0xbf, 0xa8, 0x79, 0xbf, 0x0a, //
        0xae, 0xd6, 0x83, 0x30, 0x7f, 0xda, 0x0c, 0x6d, //
        0x73, 0xce, 0x01, 0x8b, 0x6e, 0x34, 0xfa, 0xaa,
    ],
    entropy_reseed: [
        0x8e, 0xc6, 0xf7, 0xd5, 0xa8, 0xe2, 0xe8, 0x8f, //
        0x43, 0x98, 0x6f, 0x70, 0xb8, 0x6e, 0x05, 0x0d, //
        0x07, 0xc8, 0x4b, 0x93, 0x1b, 0xcf, 0x18, 0xe6, //
        0x01, 0xc5, 0xa3, 0xee, 0xe3, 0x06, 0x4c, 0x82,
    ],
    additional_reseed: [
        0x1a, 0xb4, 0xca, 0x90, 0x14, 0xfa, 0x98, 0xa5, //
        0x59, 0x38, 0x31, 0x6d, 0xe8, 0xba, 0x5a, 0x68, //
        0xc6, 0x29, 0xb0, 0x74, 0x1b, 0xdd, 0x05, 0x8c, //
        0x4d, 0x70, 0xc9, 0x1c, 0xda, 0x50, 0x99, 0xb3,
    ],
    additional_1: [
        0x16, 0xe2, 0xd0, 0x72, 0x1b, 0x58, 0xd8, 0x39, //
        0xa1, 0x22, 0x85, 0x2a, 0xbd, 0x3b, 0xf2, 0xc9, //
        0x42, 0xa3, 0x1c, 0x84, 0xd8, 0x2f, 0xca, 0x74, //
        0x21, 0x18, 0x71, 0x88, 0x0d, 0x71, 0x62, 0xff,
    ],
    additional_2: [
        0x53, 0x68, 0x6f, 0x04, 0x2a, 0x7b, 0x08, 0x7d, //
        0x5d, 0x2e, 0xca, 0x0d, 0x2a, 0x96, 0xde, 0x13, //
        0x1f, 0x27, 0x5e, 0xd7, 0x15, 0x11, 0x89, 0xf7, //
        0xca, 0x52, 0xde, 0xaa, 0x78, 0xb7, 0x9f, 0xb2,
    ],
    returned: [
        0xdd, 0xa0, 0x4a, 0x2c, 0xa7, 0xb8, 0x14, 0x7a, //
        0xf1, 0x54, 0x8f, 0x5d, 0x08, 0x65, 0x91, 0xca, //
        0x4f, 0xd9, 0x51, 0xa3, 0x45, 0xce, 0x52, 0xb3, //
        0xcd, 0x49, 0xd4, 0x7e, 0x84, 0xaa, 0x31, 0xa1, //
        0x83, 0xe3, 0x1f, 0xbc, 0x42, 0xa1, 0xff, 0x1d, //
        0x95, 0xaf, 0xec, 0x71, 0x43, 0xc8, 0x00, 0x8c, //
        0x97, 0xbc, 0x2a, 0x9c, 0x09, 0x1d, 0xf0, 0xa7, //
        0x63, 0x84, 0x83, 0x91, 0xf6, 0x8c, 0xb4, 0xa3, //
        0x66, 0xad, 0x89, 0x85, 0x7a, 0xc7, 0x25, 0xa5, //
        0x3b, 0x30, 0x3d, 0xde, 0xa7, 0x67, 0xbe, 0x8d, //
        0xc5, 0xf6, 0x05, 0xb1, 0xb9, 0x5f, 0x6d, 0x24, //
        0xc9, 0xf0, 0x6b, 0xe6, 0x5a, 0x97, 0x3a, 0x08, //
        0x93, 0x20, 0xb3, 0xcc, 0x42, 0x56, 0x9d, 0xcf, //
        0xd4, 0xb9, 0x2b, 0x62, 0xa9, 0x93, 0x78, 0x5b, //
        0x03, 0x01, 0xb3, 0xfc, 0x45, 0x24, 0x45, 0x65, //
        0x6f, 0xce, 0x22, 0x66, 0x48, 0x27, 0xb8, 0x8f,
    ],
};

/// CAVP `drbgvectors_pr_true/HMAC_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`,
/// `[AdditionalInputLen = 256]`, `COUNT = 0` of the first such group, in the file's order:
/// `EntropyInput`, `Nonce`, `PersonalizationString`, the first `AdditionalInput` and
/// `EntropyInputPR`, the second of each, and `ReturnedBits`.
const KAT_PR: PredictionResistanceKat = PredictionResistanceKat {
    entropy: [
        0x42, 0x94, 0x67, 0x1d, 0x49, 0x3d, 0xc0, 0x85, //
        0xb5, 0x18, 0x46, 0x07, 0xd7, 0xde, 0x2f, 0xf2, //
        0xb6, 0xac, 0xeb, 0x73, 0x4a, 0x1b, 0x02, 0x6f, //
        0x6c, 0xfe, 0xe7, 0xc5, 0xa9, 0x0f, 0x03, 0xda,
    ],
    nonce: [
        0xd0, 0x71, 0x54, 0x4e, 0x59, 0x92, 0x35, 0xd5, //
        0xeb, 0x38, 0xb6, 0x4b, 0x55, 0x1d, 0x2a, 0x6e,
    ],
    perso: [
        0x63, 0xbc, 0x76, 0x9a, 0xe1, 0xd9, 0x5a, 0x98, //
        0xbd, 0xe8, 0x70, 0xe4, 0xdb, 0x77, 0x76, 0x29, //
        0x70, 0x41, 0xd3, 0x7c, 0x8a, 0x5c, 0x68, 0x8d, //
        0x4e, 0x02, 0x4b, 0x78, 0xd8, 0x3f, 0x4d, 0x78,
    ],
    additional_1: [
        0x28, 0x84, 0x8b, 0xec, 0xd3, 0xf4, 0x76, 0x96, //
        0xf1, 0x24, 0xf4, 0xb1, 0x48, 0x53, 0xa4, 0x56, //
        0x15, 0x6f, 0x69, 0xbe, 0x58, 0x3a, 0x7d, 0x46, //
        0x82, 0xcf, 0xf8, 0xd4, 0x4b, 0x39, 0xe1, 0xd3,
    ],
    entropy_1: [
        0xdb, 0x9b, 0x47, 0x90, 0xb6, 0x23, 0x36, 0xfb, //
        0xb9, 0xa6, 0x84, 0xb8, 0x29, 0x47, 0x06, 0x53, //
        0x93, 0xee, 0xef, 0x8f, 0x57, 0xbd, 0x24, 0x77, //
        0x14, 0x1a, 0xd1, 0x7e, 0x77, 0x6d, 0xac, 0x34,
    ],
    additional_2: [
        0x8b, 0xfc, 0xe0, 0xb7, 0x13, 0x26, 0x61, 0xc3, //
        0xcd, 0x78, 0x17, 0x5d, 0x83, 0x92, 0x6f, 0x64, //
        0x3e, 0x36, 0xf7, 0x60, 0x8e, 0xec, 0x2c, 0x5d, //
        0xac, 0x3d, 0xdc, 0xba, 0xcc, 0x8c, 0x21, 0x82,
    ],
    entropy_2: [
        0x4a, 0x9a, 0xbe, 0x80, 0xf6, 0xf5, 0x22, 0xf2, //
        0x98, 0x78, 0xbe, 0xdf, 0x82, 0x45, 0xb2, 0x79, //
        0x40, 0xa7, 0x64, 0x71, 0x00, 0x6f, 0xb4, 0xa4, //
        0x11, 0x0b, 0xeb, 0x4d, 0xec, 0xb6, 0xc3, 0x41,
    ],
    returned: [
        0xe5, 0x80, 0xdc, 0x96, 0x91, 0x94, 0xb2, 0xb1, //
        0x8a, 0x97, 0x47, 0x8a, 0xef, 0x9d, 0x1a, 0x72, //
        0x39, 0x0a, 0xff, 0x14, 0x56, 0x27, 0x47, 0xbf, //
        0x08, 0x0d, 0x74, 0x15, 0x27, 0xa6, 0x65, 0x5c, //
        0xe7, 0xfc, 0x13, 0x53, 0x25, 0xb4, 0x57, 0x48, //
        0x3a, 0x9f, 0x9c, 0x70, 0xf9, 0x11, 0x65, 0xa8, //
        0x11, 0xcf, 0x45, 0x24, 0xb5, 0x0d, 0x51, 0x19, //
        0x9a, 0x0d, 0xf3, 0xbd, 0x60, 0xd1, 0x2a, 0xba, //
        0xc2, 0x7d, 0x0b, 0xf6, 0x61, 0x8e, 0x6b, 0x11, //
        0x4e, 0x05, 0x42, 0x03, 0x52, 0xe2, 0x3f, 0x36, //
        0x03, 0xdf, 0xe8, 0xa2, 0x25, 0xdc, 0x19, 0xb3, //
        0xd1, 0xff, 0xf1, 0xdc, 0x24, 0x5d, 0xc6, 0xb1, //
        0xdf, 0x24, 0xc7, 0x41, 0x74, 0x4b, 0xec, 0x3f, //
        0x94, 0x37, 0xdb, 0xbf, 0x22, 0x2d, 0xf8, 0x48, //
        0x81, 0xa4, 0x57, 0xa5, 0x89, 0xe7, 0x81, 0x5e, //
        0xf1, 0x32, 0xf6, 0x86, 0xb7, 0x60, 0xf0, 0x12,
    ],
};

/// The two records.
const KATS: Kats = Kats { kat: KAT, kat_pr: KAT_PR };

/// The answers [`hmac_drbg_self_test`] runs against: [`KATS`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="hmac_drbg"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of each record's
/// returned bits is wrong, so that the self-test fails as it would on a fault in the
/// implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "hmac_drbg"))]
const SELF_TEST_KATS: Kats = KATS;
#[cfg(bouncycastle_fips_corrupt_kat = "hmac_drbg")]
const SELF_TEST_KATS: Kats = {
    let mut kats = KATS;
    kats.kat.returned[0] ^= 0x01;
    kats.kat_pr.returned[0] ^= 0x01;
    kats
};

/// Runs the HMAC_DRBG self-test: instantiate, reseed and generate of a CAVP record over SHA-256
/// against its compiled-in output, and of a record with prediction resistance, after the SHA-256
/// and HMAC self-tests if those have not passed. If it has not run when the first HMAC_DRBG is
/// created, the constructor runs it, and panics if it fails. It may be run again at any time; once
/// it has passed, DRBGs stay available while it runs again. Hash_DRBG has a self-test of its own,
/// [`hash_drbg_self_test`](crate::hash_drbg_self_test()).
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-256 or HMAC self-test's error, naming it, if that self-test had not passed and fails
///   now. The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if an output differs. The module is then in the
///   error state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the HMAC_DRBG self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs: its next HMAC or
/// generate stops.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_rng::{hmac_drbg_self_test, hmac_drbg_self_test_status};
///
/// hmac_drbg_self_test().expect("the HMAC_DRBG self-test passes");
/// assert_eq!(hmac_drbg_self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn hmac_drbg_self_test() -> Result<(), SelfTestError> {
    // The KAT's HMAC goes through the gates of HMAC and SHA-256, which would run those self-tests
    // on first use too, but only refuse the KAT's key if one failed. Run first, its failure is an
    // error naming it. In the error state the cell refuses by itself, naming this algorithm.
    if error_state().is_none() && sha256_self_test_status() != SelfTestStatus::Passed {
        sha256_self_test()?;
    }
    if error_state().is_none() && hmac::self_test_status() != SelfTestStatus::Passed {
        hmac::self_test()?;
    }
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kats_match(opaque(&SELF_TEST_KATS)))
}

/// Where the HMAC_DRBG self-test stands. An HMAC_DRBG can be created only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only HMAC_DRBG.
pub fn hmac_drbg_self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every HMAC_DRBG is created through (`new_uninitialized`, which `new_from_os` and
/// `Default` call). It admits only in `Passed`. On first use (`NotRun`) it runs the self-test
/// itself, and while another thread's first run is in progress (`Running`) it waits for that run;
/// either way it then admits or panics on the result. `Failed`, and the module error state, panic
/// without running anything. The KAT's DRBG does not come through here, so the run this starts
/// never re-enters it.
///
/// # Panics
/// Unless the self-test has passed: the constructors return no `Result`.
pub(crate) fn require_passed() {
    let status = match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => match bouncycastle_digest::integrity::module_gate() {
            Ok(()) => return,
            Err(status) => status,
        },
        SelfTestStatus::NotRun | SelfTestStatus::Running => match hmac_drbg_self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => match bouncycastle_digest::integrity::module_gate() {
                Ok(()) => return,
                Err(status) => status,
            },
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => e.status(),
        },
        SelfTestStatus::Failed => SelfTestStatus::Failed,
    };
    if let Some(help) = bouncycastle_digest::integrity::start_up_help() {
        panic!("HMAC_DRBG cannot be used: {help}");
    }
    panic!("HMAC_DRBG cannot be used: its FIPS 140-3 self-test is {status:?}");
}

/// [`hmac_drbg_self_test`]'s known-answer tests over the given answers. Separate from the run so
/// that the unit tests can check that a wrong answer fails without putting the test process in the
/// error state.
fn kats_match(kats: &Kats) -> bool {
    kat_matches(&kats.kat) && kat_pr_matches(&kats.kat_pr)
}

fn kat_matches(kat: &DrbgKat) -> bool {
    kat.is_answered_by(HMACDRBG_SHA256::new_uninitialized_ungated())
}

fn kat_pr_matches(kat: &PredictionResistanceKat) -> bool {
    kat.is_answered_by(HMACDRBG_SHA256::new_uninitialized_ungated())
}

// Of these tests only the one of a refused reseed touches STATUS, which is process-global and
// shared with every other unit test of the crate, and it leaves it `Passed`; none touches the
// module error state. The status, the gate and the error state are
// tested by the `hmac_drbg_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash_drbg_self_test::tests::{
        assert_every_byte_matters, assert_refused_reseeds_fail, refused_reseeds,
    };

    #[test]
    fn the_known_answers_pass() {
        assert!(kats_match(&KATS));
    }

    /// Neither record stands in for the other.
    #[test]
    fn either_record_alone_fails_the_self_test() {
        let mut kats = KATS;
        kats.kat.returned[127] ^= 0x80;
        assert!(!kats_match(&kats));
        let mut kats = KATS;
        kats.kat_pr.returned[127] ^= 0x80;
        assert!(!kats_match(&kats));
    }

    #[test]
    fn every_changed_byte_fails() {
        assert_every_byte_matters(&KAT, DrbgKat::fields, kat_matches);
        assert_every_byte_matters(&KAT_PR, PredictionResistanceKat::fields, kat_pr_matches);
    }

    #[test]
    fn a_refused_reseed_fails_the_self_test() {
        sha256_self_test().unwrap();
        hmac::self_test().unwrap();
        assert_refused_reseeds_fail(&STATUS, || {
            refused_reseeds(&KAT_PR).iter().all(|kat| !kat_pr_matches(kat))
        });
    }

    /// As Hash_DRBG's: run with the `cfg`.
    #[cfg(bouncycastle_fips_corrupt_kat = "hmac_drbg")]
    #[test]
    fn every_hmac_drbg_check_fails_on_the_corrupted_answers() {
        assert!(!kat_matches(&SELF_TEST_KATS.kat));
        assert!(!kat_pr_matches(&SELF_TEST_KATS.kat_pr));
    }
}
