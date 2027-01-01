//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for CTR_DRBG, and the status that
//! gates every CTR_DRBG on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the CTR_DRBG one and nothing else. FIPS 140-3 IG 10.3.A Resolution 6 asks for
//! "separate CASTs for each implemented DRBG algorithm (e.g. separate tests for HMAC_DRBG,
//! CTR_DRBG and HASH_DRBG)", so neither of the other two DRBGs' covers this one. As theirs, a
//! known answer here is one CAVP record, which instantiates, reseeds and generates in one sweep, or
//! which has prediction resistance and goes through a `ReseedingDRBG`.
//!
//! There are two records of each kind, one with the derivation function and one without. The
//! resolution does not ask for both by name, but SP 800-90A Rev. 1 specifies the two as separate
//! instantiate (Sections 10.2.1.3.1 and 10.2.1.3.2), reseed (10.2.1.4.1 and 10.2.1.4.2) and
//! generate (10.2.1.5.1 and 10.2.1.5.2) processes, and its Section 11.3.1 has testing "performed on
//! all implemented DRBG mechanism functions". All are over AES-128 at 128 bits, a strength
//! available in normal operation (11.3.2), and together gate the CTR_DRBG over AES-128, AES-192 and
//! AES-256: they test the DRBG's own construction, and AES has its own CAST.
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KATS`]); no file is read. Copied from, and checked against, the
//! NIST CAVP DRBG test vectors (`drbgtestvectors.zip`, from
//! <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators>),
//! file `drbgvectors_pr_false.zip` / `CTR_DRBG.rsp`, `[PredictionResistance = False]`, `COUNT = 0`
//! of the first group with these headers, so that every input of the three functions is
//! exercised:
//!
//! * `[AES-128 use df]`, `[PersonalizationStringLen = 128]`, `[AdditionalInputLen = 128]`;
//! * `[AES-128 no df]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, which
//!   has no nonce.
//!
//! Each is instantiate, reseed, generate twice, and the second output is `ReturnedBits`. With
//! prediction resistance, `drbgvectors_pr_true.zip` / `CTR_DRBG.rsp`, `COUNT = 0` of the first
//! group with each of the same headers but `[PredictionResistance = True]`: instantiate, and two
//! requests, with a reseed before each.
//!
//! # How the KAT reaches CTR_DRBG before it is available
//!
//! The KATs drive the same [`SP800_90A_DRBG`](crate::SP800_90A_DRBG) and
//! [`ReseedingDRBG`](crate::ReseedingDRBG) methods an application would, on `CTRDRBG_AES128` and
//! `CTRDRBG_AES128_NoDF`, made through the crate-private `new_uninitialized_ungated`, which skips
//! the gate. They encrypt through `bouncycastle-symmetric`'s public, gated AES, since this crate
//! cannot reach that one's ungated one; so [`ctr_drbg_self_test`] runs the AES self-test first if
//! it has not passed, and reports a failure of it as its own. If another thread puts the module in
//! the error state while the KAT runs, the KAT's next call panics; the status is `Failed` either
//! way, and the panic propagates out of [`ctr_drbg_self_test`] and out of whichever constructor
//! started the run.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`ctr_drbg_self_test`] can move it to `Passed`, and
//! only by producing the known answers. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! A CTR_DRBG can be created only while the status reads `Passed` ([`require_passed`]). The
//! first one asked for before any run starts the self-test itself, so the CAST still runs before
//! the first use of CTR_DRBG, and one asked for during the first run waits for it. The
//! constructors are infallible, so a refusal panics. A re-run reads `Passed` while it runs (IG
//! 10.3.E Resolution 5), so DRBGs stay available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state, opaque,
};
use bouncycastle_symmetric::aes;

use crate::hash_drbg_self_test::{DrbgKat, PredictionResistanceKat};
use crate::{CTRDRBG_AES128, CTRDRBG_AES128_NoDF};

/// The CTR_DRBG self-test status. Only [`ctr_drbg_self_test`] runs it, so only the CTR_DRBG KAT
/// can make it `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::CTR_DRBG);

/// The CAVP records (the module docs name them), their fields in the file's order:
/// `EntropyInput`, `Nonce`, `PersonalizationString`, `EntropyInputReseed`,
/// `AdditionalInputReseed`, the two `AdditionalInput`s and `ReturnedBits`; or with prediction
/// resistance, after the third, the first `AdditionalInput` and `EntropyInputPR`, the second of
/// each, and `ReturnedBits`.
#[derive(Clone, Copy)]
struct Kats {
    /// With the derivation function.
    df: DrbgKat<16, 8, 16, 64>,
    /// Without it: the entropy input is `seedlen`, and there is no nonce.
    no_df: DrbgKat<32, 0, 32, 64>,
    /// The two again with prediction resistance.
    df_pr: PredictionResistanceKat<16, 8, 16, 64>,
    no_df_pr: PredictionResistanceKat<32, 0, 32, 64>,
}

const KATS: Kats = Kats {
    df: DrbgKat {
        entropy: [
            0xe1, 0x4e, 0xd7, 0x06, 0x4a, 0x97, 0x81, 0x4d, //
            0xd3, 0x26, 0xb9, 0xa0, 0x5b, 0xc4, 0x45, 0x43,
        ],
        nonce: [0x87, 0x62, 0x40, 0xc1, 0xf7, 0xde, 0x3d, 0xba],
        perso: [
            0x26, 0xcc, 0xf5, 0x68, 0x48, 0xa0, 0x48, 0x72, //
            0x1d, 0x0a, 0xad, 0x87, 0xd6, 0xfc, 0x65, 0xf0,
        ],
        entropy_reseed: [
            0x7e, 0xc4, 0xac, 0x66, 0x0f, 0xa0, 0xbb, 0xfa, //
            0x66, 0xac, 0x38, 0x02, 0xe5, 0x11, 0x90, 0x1f,
        ],
        additional_reseed: [
            0x88, 0x35, 0xd2, 0x8e, 0x7f, 0x85, 0xa4, 0xe9, //
            0x50, 0x87, 0xbd, 0xd1, 0xbb, 0x7a, 0xd5, 0x7e,
        ],
        additional_1: [
            0x2a, 0x9b, 0xd5, 0x0b, 0xbb, 0x20, 0xfe, 0xfe, //
            0x24, 0x64, 0x9f, 0x5f, 0x80, 0xee, 0xde, 0x66,
        ],
        additional_2: [
            0xf7, 0xce, 0x3d, 0x5c, 0x6c, 0x38, 0x1e, 0x56, //
            0xb2, 0x54, 0x10, 0xc6, 0x90, 0x9c, 0x10, 0x74,
        ],
        returned: [
            0xd2, 0xf3, 0x13, 0x0d, 0x30, 0x9b, 0xed, 0x1d, //
            0xa6, 0x55, 0x45, 0xb9, 0xd7, 0x93, 0xe0, 0x35, //
            0xfd, 0x25, 0x64, 0x30, 0x3d, 0x1f, 0xdc, 0xfb, //
            0x6c, 0x7f, 0xee, 0x01, 0x95, 0x00, 0xd9, 0xf5, //
            0xd4, 0x34, 0xfa, 0xb2, 0xd3, 0xc8, 0xd1, 0x5e, //
            0x39, 0xa2, 0x5f, 0x96, 0x5a, 0xaa, 0x80, 0x4c, //
            0x71, 0x41, 0x40, 0x7e, 0x90, 0xc4, 0xa8, 0x6a, //
            0x6c, 0x8d, 0x30, 0x3c, 0xe8, 0x3b, 0xfb, 0x34,
        ],
    },
    no_df: DrbgKat {
        entropy: [
            0x28, 0x9e, 0x5c, 0x82, 0x83, 0xcb, 0xd7, 0xdb, //
            0xe7, 0x07, 0x25, 0x5c, 0xb3, 0xcf, 0x29, 0x07, //
            0xd8, 0xa5, 0xce, 0x5b, 0x34, 0x73, 0x14, 0x96, //
            0x6f, 0x9b, 0x2b, 0xeb, 0xb1, 0xa1, 0xe2, 0x00,
        ],
        nonce: [],
        perso: [
            0x7f, 0x7b, 0x59, 0xf2, 0x35, 0x10, 0xb9, 0x76, //
            0xfe, 0x15, 0x5d, 0x04, 0x75, 0x25, 0xc9, 0x4e, //
            0x2d, 0xac, 0xb3, 0x0d, 0x77, 0xac, 0x8b, 0x09, //
            0x28, 0x15, 0x44, 0xdd, 0x81, 0x5d, 0x52, 0x93,
        ],
        entropy_reseed: [
            0x98, 0xc5, 0x22, 0x02, 0x8f, 0x36, 0xfc, 0x6b, //
            0x85, 0xa8, 0xf3, 0xc0, 0x03, 0xef, 0xd4, 0xb1, //
            0x30, 0xdd, 0x90, 0x18, 0x0e, 0xc8, 0x1c, 0xf7, //
            0xc6, 0x7d, 0x4c, 0x53, 0xd1, 0x0f, 0x00, 0x22,
        ],
        additional_reseed: [
            0xf7, 0xa0, 0x37, 0x83, 0x28, 0xd9, 0x39, 0xf0, //
            0xf8, 0x52, 0x1e, 0x39, 0x40, 0x9d, 0x71, 0x75, //
            0xd8, 0x73, 0x19, 0xc7, 0x59, 0x7a, 0x90, 0x50, //
            0x41, 0x4f, 0x7a, 0xdc, 0x39, 0x2a, 0x32, 0x8d,
        ],
        additional_1: [
            0x19, 0xc2, 0x86, 0xf5, 0xb3, 0x61, 0x94, 0xd1, //
            0xcc, 0x62, 0xc0, 0x18, 0x81, 0x40, 0xbc, 0x9d, //
            0x61, 0xd2, 0xa9, 0xc5, 0xd8, 0x8b, 0xb5, 0xae, //
            0xbc, 0x22, 0x4b, 0xfb, 0x04, 0xdf, 0xca, 0x83,
        ],
        additional_2: [
            0x82, 0x06, 0x50, 0xc3, 0x20, 0x1d, 0x34, 0x7f, //
            0x5b, 0x20, 0xd3, 0xd2, 0x5d, 0x1c, 0x8c, 0x7b, //
            0xef, 0x4d, 0x9f, 0x66, 0xa5, 0xa0, 0x4c, 0x7d, //
            0xd9, 0xd6, 0x69, 0xe9, 0x51, 0x82, 0xa0, 0xc4,
        ],
        returned: [
            0x79, 0xa7, 0x9d, 0x44, 0xed, 0xad, 0xa5, 0x8e, //
            0x3f, 0xc1, 0x2a, 0x4e, 0x36, 0xae, 0x90, 0x0e, //
            0xea, 0xce, 0x29, 0x02, 0x65, 0xf0, 0x12, 0x62, //
            0xf4, 0x0f, 0x29, 0x58, 0xa7, 0x0d, 0xcb, 0xd4, //
            0xd4, 0x18, 0x5f, 0x70, 0x8c, 0x08, 0x8e, 0xde, //
            0x7f, 0xf8, 0xc8, 0x37, 0x5f, 0x44, 0xf4, 0x01, //
            0x2f, 0x25, 0x12, 0xd3, 0x83, 0x28, 0xa5, 0xdf, //
            0x17, 0x1a, 0x17, 0x02, 0x9d, 0x90, 0xf1, 0x85,
        ],
    },
    df_pr: PredictionResistanceKat {
        entropy: [
            0x92, 0x89, 0x8f, 0x31, 0xfa, 0x1c, 0xff, 0x6d, //
            0x18, 0x2f, 0x26, 0x06, 0x43, 0xdf, 0xf8, 0x18,
        ],
        nonce: [0xc2, 0xa4, 0xd9, 0x72, 0xc3, 0xb9, 0xb6, 0x97],
        perso: [
            0xea, 0x65, 0xee, 0x60, 0x26, 0x4e, 0x7e, 0xb6, //
            0x0e, 0x82, 0x68, 0xc4, 0x37, 0x3c, 0x5c, 0x0b,
        ],
        additional_1: [
            0x1a, 0x40, 0xfa, 0xe3, 0xcc, 0x6c, 0x7c, 0xa0, //
            0xf8, 0xda, 0xba, 0x59, 0x23, 0x6d, 0xad, 0x1d,
        ],
        entropy_1: [
            0x20, 0x72, 0x8a, 0x06, 0xf8, 0x6f, 0x8d, 0xd4, //
            0x41, 0xe2, 0x72, 0xb7, 0xc4, 0x2c, 0xe8, 0x10,
        ],
        additional_2: [
            0x9f, 0x72, 0x76, 0x6c, 0xc7, 0x46, 0xe5, 0xed, //
            0x2e, 0x53, 0x20, 0x12, 0xbc, 0x59, 0x31, 0x8c,
        ],
        entropy_2: [
            0x3d, 0xb0, 0xf0, 0x94, 0xf3, 0x05, 0x50, 0x33, //
            0x17, 0x86, 0x3e, 0x22, 0x08, 0xf7, 0xa5, 0x01,
        ],
        returned: [
            0x5a, 0x35, 0x39, 0x87, 0x0f, 0x4d, 0x22, 0xa4, //
            0x09, 0x24, 0xee, 0x71, 0xc9, 0x6f, 0xac, 0x72, //
            0x0a, 0xd6, 0xf0, 0x88, 0x82, 0xd0, 0x83, 0x28, //
            0x73, 0xec, 0x3f, 0x93, 0xd8, 0xab, 0x45, 0x23, //
            0xf0, 0x7e, 0xac, 0x45, 0x14, 0x5e, 0x93, 0x9f, //
            0xb1, 0xd6, 0x76, 0x43, 0x3d, 0xb6, 0xe8, 0x08, //
            0x88, 0xf6, 0xda, 0x89, 0x08, 0x77, 0x42, 0xfe, //
            0x1a, 0xf4, 0x3f, 0xc4, 0x23, 0xc5, 0x1f, 0x68,
        ],
    },
    no_df_pr: PredictionResistanceKat {
        entropy: [
            0xf6, 0x23, 0x91, 0x1b, 0xb7, 0xef, 0xe5, 0xf6, //
            0xc4, 0xe9, 0x69, 0x79, 0x97, 0x24, 0xb3, 0x17, //
            0xd6, 0xaa, 0x21, 0x07, 0xa3, 0x56, 0xab, 0x6a, //
            0x05, 0x14, 0x3e, 0xee, 0x99, 0xe6, 0x75, 0xb3,
        ],
        nonce: [],
        perso: [
            0x19, 0x73, 0x3e, 0xdb, 0xc2, 0x0b, 0xed, 0xc0, //
            0xbc, 0x26, 0x9c, 0x48, 0x37, 0xa1, 0xa4, 0x71, //
            0x37, 0x7c, 0xfe, 0xb6, 0xcd, 0x60, 0x03, 0x9e, //
            0x49, 0x44, 0xb3, 0x1a, 0xf7, 0x3b, 0xc4, 0xc0,
        ],
        additional_1: [
            0x05, 0x91, 0xfe, 0xff, 0xa7, 0x7d, 0xe2, 0x23, //
            0xd6, 0xfb, 0x1a, 0x91, 0x57, 0x9f, 0x76, 0x6c, //
            0x4c, 0x09, 0xf3, 0xe9, 0x54, 0x0d, 0x14, 0xfd, //
            0x2e, 0xe9, 0x88, 0x94, 0xf7, 0xa8, 0x00, 0x53,
        ],
        entropy_1: [
            0x60, 0xa8, 0x09, 0xd6, 0x3f, 0x6d, 0x5e, 0xfe, //
            0xb4, 0x33, 0x5b, 0x81, 0x9e, 0x1d, 0x0a, 0x06, //
            0xb7, 0xbe, 0x66, 0x87, 0x65, 0xca, 0x72, 0xf5, //
            0x40, 0x49, 0x92, 0xa0, 0xe9, 0x0b, 0x7a, 0x70,
        ],
        additional_2: [
            0xc5, 0xf7, 0xb2, 0x82, 0xa5, 0x16, 0xa2, 0xf8, //
            0x31, 0xd6, 0x68, 0xca, 0x44, 0x48, 0x66, 0x2c, //
            0x92, 0x90, 0x7c, 0xbb, 0xfa, 0x9b, 0x90, 0xc3, //
            0x74, 0x5e, 0xa2, 0xe7, 0x9b, 0x28, 0xec, 0x6d,
        ],
        entropy_2: [
            0x53, 0x0e, 0x7a, 0x6d, 0xfa, 0x63, 0x39, 0xaa, //
            0xa6, 0x66, 0x1b, 0xc4, 0xfb, 0x13, 0xff, 0x1f, //
            0x35, 0x1c, 0x79, 0xe9, 0xd3, 0x41, 0x5e, 0x2d, //
            0x0d, 0x57, 0x0b, 0x8f, 0x99, 0x07, 0xc8, 0xb4,
        ],
        returned: [
            0xe1, 0x08, 0xb1, 0xbd, 0x65, 0x92, 0x8d, 0x80, //
            0x97, 0x19, 0x0c, 0x10, 0x63, 0x21, 0xe9, 0xfc, //
            0xb3, 0xb9, 0x30, 0xef, 0x3b, 0x74, 0x42, 0x1e, //
            0xd8, 0xe7, 0x08, 0x02, 0xd3, 0xf0, 0x6e, 0xbe, //
            0x73, 0x38, 0x94, 0x8c, 0xbf, 0x08, 0xab, 0x91, //
            0xcd, 0xf7, 0x1d, 0xd3, 0x98, 0xdd, 0xc4, 0x75, //
            0x2b, 0x6d, 0x3d, 0xbc, 0x26, 0x5f, 0xe8, 0x36, //
            0x58, 0x87, 0x83, 0xfb, 0xdd, 0xd5, 0x09, 0xfb,
        ],
    },
};

/// The answers [`ctr_drbg_self_test`] runs against: [`KATS`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="ctr_drbg"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of each record's
/// returned bits is wrong, so that the self-test fails as it would on a fault in the
/// implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "ctr_drbg"))]
const SELF_TEST_KATS: Kats = KATS;
#[cfg(bouncycastle_fips_corrupt_kat = "ctr_drbg")]
const SELF_TEST_KATS: Kats = {
    let mut kats = KATS;
    kats.df.returned[0] ^= 0x01;
    kats.no_df.returned[0] ^= 0x01;
    kats.df_pr.returned[0] ^= 0x01;
    kats.no_df_pr.returned[0] ^= 0x01;
    kats
};

/// Runs the CTR_DRBG self-test: instantiate, reseed and generate of two CAVP records over AES-128,
/// one with the derivation function and one without, against their compiled-in outputs, and of two
/// with prediction resistance, after the AES self-test if that has not passed. If it has not run
/// when the first CTR_DRBG is created, the constructor runs it, and panics if it fails. It may be
/// run again at any time; once it has passed, DRBGs stay available while it runs again. Hash_DRBG
/// and HMAC_DRBG have self-tests of their own,
/// [`hash_drbg_self_test`](crate::hash_drbg_self_test()) and
/// [`hmac_drbg_self_test`](crate::hmac_drbg_self_test()).
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The AES self-test's error, naming AES, if that self-test had not passed and fails now, as it
///   does where `BC_AES_ENGINE` names an engine that cannot run here
///   (`bouncycastle_symmetric::aes::engine_refusal`). The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if an output differs. The module is then in the
///   error state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the CTR_DRBG self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs: its next step stops.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_rng::{ctr_drbg_self_test, ctr_drbg_self_test_status};
///
/// ctr_drbg_self_test().expect("the CTR_DRBG self-test passes");
/// assert_eq!(ctr_drbg_self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn ctr_drbg_self_test() -> Result<(), SelfTestError> {
    // The KAT's AES keys go through AES's own gate, which would run that self-test on first use
    // too, but only refuse the KAT's key if it failed. Run first, its failure is an error naming
    // it. In the error state the cell refuses by itself, naming this algorithm.
    if error_state().is_none() && aes::self_test_status() != SelfTestStatus::Passed {
        aes::self_test()?;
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

/// Where the CTR_DRBG self-test stands. A CTR_DRBG can be created only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only CTR_DRBG.
pub fn ctr_drbg_self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every CTR_DRBG is created through (`new_uninitialized`, which `new_from_os` and
/// `Default` call). It admits only in `Passed`. On first use (`NotRun`) it runs the self-test
/// itself, and while another thread's first run is in progress (`Running`) it waits for that run;
/// either way it then admits or panics on the result. `Failed`, and the module error state, panic
/// without running anything. The KAT's DRBGs do not come through here, so the run this starts
/// never re-enters it.
///
/// In a process whose `BC_AES_ENGINE` named no engine it can run, it panics with the reason and
/// runs nothing, as AES's own gate refuses a key: a self-test of AES there could only fail, and
/// would put the module in the error state over a setting.
///
/// # Panics
/// Unless the self-test has passed and AES has an engine: the constructors return no `Result`.
pub(crate) fn require_passed() {
    let status = STATUS.get();
    if status != SelfTestStatus::Failed
        && let Some(refusal) = aes::engine_refusal()
    {
        panic!("CTR_DRBG cannot be used: {refusal}");
    }
    let status = match status {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => match bouncycastle_digest::integrity::module_gate() {
            Ok(()) => return,
            Err(status) => status,
        },
        SelfTestStatus::NotRun | SelfTestStatus::Running => match ctr_drbg_self_test() {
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
        panic!("CTR_DRBG cannot be used: {help}");
    }
    panic!("CTR_DRBG cannot be used: its FIPS 140-3 self-test is {status:?}");
}

/// [`ctr_drbg_self_test`]'s known-answer tests over the given answers. Separate from the run so
/// that the unit tests can check that a wrong answer fails without putting the test process in the
/// error state.
fn kats_match(kats: &Kats) -> bool {
    df_matches(&kats.df)
        && no_df_matches(&kats.no_df)
        && df_pr_matches(&kats.df_pr)
        && no_df_pr_matches(&kats.no_df_pr)
}

fn df_matches(kat: &DrbgKat<16, 8, 16, 64>) -> bool {
    kat.is_answered_by(CTRDRBG_AES128::new_uninitialized_ungated())
}

fn no_df_matches(kat: &DrbgKat<32, 0, 32, 64>) -> bool {
    kat.is_answered_by(CTRDRBG_AES128_NoDF::new_uninitialized_ungated())
}

fn df_pr_matches(kat: &PredictionResistanceKat<16, 8, 16, 64>) -> bool {
    kat.is_answered_by(CTRDRBG_AES128::new_uninitialized_ungated())
}

fn no_df_pr_matches(kat: &PredictionResistanceKat<32, 0, 32, 64>) -> bool {
    kat.is_answered_by(CTRDRBG_AES128_NoDF::new_uninitialized_ungated())
}

// Of these tests only the one of a refused reseed touches STATUS, which is process-global and
// shared with every other unit test of the crate, and it leaves it `Passed`; none touches the
// module error state. The status, the gate and the error state are
// tested by the `ctr_drbg_fips_*` integration tests, one binary per scenario.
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

    #[test]
    fn every_changed_byte_fails() {
        assert_every_byte_matters(&KATS.df, DrbgKat::fields, df_matches);
        assert_every_byte_matters(&KATS.no_df, DrbgKat::fields, no_df_matches);
        let fields = PredictionResistanceKat::fields;
        assert_every_byte_matters(&KATS.df_pr, fields, df_pr_matches);
        let fields = PredictionResistanceKat::fields;
        assert_every_byte_matters(&KATS.no_df_pr, fields, no_df_pr_matches);
    }

    /// No record stands in for another.
    #[test]
    fn any_record_alone_fails_the_self_test() {
        let returned: [fn(&mut Kats) -> &mut [u8; 64]; 4] = [
            |kats| &mut kats.df.returned,
            |kats| &mut kats.no_df.returned,
            |kats| &mut kats.df_pr.returned,
            |kats| &mut kats.no_df_pr.returned,
        ];
        for returned in returned {
            let mut kats = KATS;
            returned(&mut kats)[63] ^= 0x80;
            assert!(!kats_match(&kats));
        }
    }

    #[test]
    fn a_refused_reseed_fails_the_self_test() {
        aes::self_test().unwrap();
        assert_refused_reseeds_fail(&STATUS, || {
            refused_reseeds(&KATS.df_pr).iter().all(|kat| !df_pr_matches(kat))
                && refused_reseeds(&KATS.no_df_pr).iter().all(|kat| !no_df_pr_matches(kat))
        });
    }

    /// As Hash_DRBG's: run with the `cfg`.
    #[cfg(bouncycastle_fips_corrupt_kat = "ctr_drbg")]
    #[test]
    fn every_ctr_drbg_check_fails_on_the_corrupted_answers() {
        assert!(!df_matches(&SELF_TEST_KATS.df));
        assert!(!no_df_matches(&SELF_TEST_KATS.no_df));
        assert!(!df_pr_matches(&SELF_TEST_KATS.df_pr));
        assert!(!no_df_pr_matches(&SELF_TEST_KATS.no_df_pr));
    }
}
