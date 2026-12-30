//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for Hash_DRBG, and the status that
//! gates every Hash_DRBG on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the Hash_DRBG one and nothing else. FIPS 140-3 IG 10.3.A Resolution 6 asks for CASTs
//! of the instantiate (SP 800-90A Rev. 1 Section 11.3.2), generate (11.3.3) and reseed (11.3.4)
//! functions, and allows them "in one sweep, since the new working state created by Reseed() is
//! cryptographically chained to the state created by Instantiate(). A KAT of a DRBG may be
//! performed by: Instantiate with known data, Reseed with other known data, Generate and then
//! compare the result to a pre-computed value." That is the CAVP procedure, so the known answer is
//! one CAVP record. Prediction resistance is not implemented, so the record is one without it. The
//! one CAST, over SHA-256 at 128 bits, a strength available in normal operation (11.3.2), gates the
//! Hash_DRBG over SHA-256 and over SHA-512: it tests the DRBG's own construction, and each hash has
//! its own CAST. HMAC_DRBG and CTR_DRBG, other DRBG algorithms, have CASTs of their own
//! (`hmac_drbg_self_test` and `ctr_drbg_self_test`).
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, the NIST
//! CAVP DRBG test vectors (`drbgtestvectors.zip`, from
//! <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/random-number-generators>),
//! file `drbgvectors_pr_false.zip` / `Hash_DRBG.rsp`, `[SHA-256]`, `[PredictionResistance =
//! False]`, `[PersonalizationStringLen = 256]`, `[AdditionalInputLen = 256]`, `COUNT = 0`, so that
//! every input of the three functions is exercised: instantiate, reseed, generate twice, and the
//! second output is `ReturnedBits`.
//!
//! # How the KAT reaches Hash_DRBG before it is available
//!
//! The KAT drives the same [`SP800_90A_DRBG`] methods an application would, on `HashDRBG_SHA256`,
//! made through the crate-private `new_uninitialized_ungated`, which skips the gate. It hashes with
//! SHA-256 from `bouncycastle-digest`, through that crate's public, gated type, since this crate
//! cannot reach its ungated one; so [`hash_drbg_self_test`] runs the SHA-256 self-test first if it
//! has not passed, and reports a failure of it as SHA-256's. If another thread puts the module in
//! the error state while the KAT runs, the KAT's next hash or generate panics; the status is
//! `Failed` either way, and the panic propagates out of [`hash_drbg_self_test`] and out of
//! whichever constructor started the run.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`hash_drbg_self_test`] can move it to `Passed`, and
//! only by producing the known answer. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! A Hash_DRBG can be created only while the status reads `Passed` ([`require_passed`]). The
//! first one asked for before any run starts the self-test itself, so the CAST still runs before
//! the first use of Hash_DRBG, and one asked for during the first run waits for it. The
//! constructors are infallible, so a refusal panics. A re-run reads `Passed` while it runs (IG
//! 10.3.E Resolution 5), so DRBGs stay available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state, opaque,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_digest::sha2::{sha256_self_test, sha256_self_test_status};

use crate::{HashDRBG_SHA256, SP800_90A_DRBG};

/// The Hash_DRBG self-test status. Only [`hash_drbg_self_test`] runs it, so only the Hash_DRBG KAT
/// can make it `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::Hash_DRBG);

/// One CAVP record: the inputs of instantiate, reseed and two generates, and the second output.
/// HMAC_DRBG's self-test holds one of its own in the same shape, the default, and CTR_DRBG's two
/// of other lengths: `SEED` of each entropy input, `NONCE`, `INPUT` of the personalization string
/// and of each additional input, and `OUT`, in bytes.
#[derive(Clone, Copy)]
pub(crate) struct DrbgKat<
    const SEED: usize = 32,
    const NONCE: usize = 16,
    const INPUT: usize = 32,
    const OUT: usize = 128,
> {
    pub(crate) entropy: [u8; SEED],
    pub(crate) nonce: [u8; NONCE],
    pub(crate) perso: [u8; INPUT],
    pub(crate) entropy_reseed: [u8; SEED],
    pub(crate) additional_reseed: [u8; INPUT],
    pub(crate) additional_1: [u8; INPUT],
    pub(crate) additional_2: [u8; INPUT],
    pub(crate) returned: [u8; OUT],
}

/// CAVP `drbgvectors_pr_false/Hash_DRBG.rsp`, `[SHA-256]`, `[PersonalizationStringLen = 256]`,
/// `[AdditionalInputLen = 256]`, `COUNT = 0`, in the file's order: `EntropyInput`, `Nonce`,
/// `PersonalizationString`, `EntropyInputReseed`, `AdditionalInputReseed`, the two
/// `AdditionalInput`s and `ReturnedBits`.
const KAT: DrbgKat = DrbgKat {
    entropy: [
        0x6c, 0x62, 0x3a, 0xea, 0x73, 0xbc, 0x8a, 0x59, //
        0xe2, 0x8c, 0x6c, 0xd9, 0xc7, 0xc7, 0xec, 0x8c, //
        0xa2, 0xe7, 0x51, 0x90, 0xbd, 0x5d, 0xca, 0xe5, //
        0x97, 0x8c, 0xf0, 0xc1, 0x99, 0xc2, 0x3f, 0x4f,
    ],
    nonce: [
        0xe5, 0x5d, 0xb0, 0x67, 0xa0, 0xed, 0x53, 0x7e, //
        0x66, 0x88, 0x6b, 0x7c, 0xda, 0x02, 0xf7, 0x72,
    ],
    perso: [
        0x1e, 0x59, 0xd7, 0x98, 0x81, 0x00, 0x83, 0xd1, //
        0xff, 0x84, 0x8e, 0x90, 0xb2, 0x5c, 0x99, 0x27, //
        0xe3, 0xdf, 0xb5, 0x5a, 0x08, 0x88, 0xb0, 0x33, //
        0x95, 0x66, 0xa9, 0xf9, 0xca, 0x75, 0x42, 0xdc,
    ],
    entropy_reseed: [
        0x9a, 0xb4, 0x01, 0x64, 0x74, 0x4c, 0x7d, 0x00, //
        0xc7, 0x8b, 0x41, 0x96, 0xf6, 0xf9, 0x17, 0xec, //
        0x33, 0xd7, 0x00, 0x30, 0xa0, 0x81, 0x2c, 0xd4, //
        0x60, 0x6c, 0x5a, 0x25, 0x38, 0x75, 0x68, 0xa9,
    ],
    additional_reseed: [
        0x4e, 0x8b, 0xea, 0xd7, 0xcb, 0xba, 0x7a, 0x7b, //
        0xc9, 0xae, 0x1e, 0x16, 0x17, 0x22, 0x2c, 0x41, //
        0x39, 0x66, 0x13, 0x47, 0x59, 0x99, 0x50, 0xe7, //
        0x22, 0x5d, 0x1e, 0x2f, 0xaa, 0x5d, 0x57, 0xf5,
    ],
    additional_1: [
        0xdc, 0xb2, 0x2a, 0x5d, 0x9f, 0x14, 0x98, 0x58, //
        0x63, 0x6f, 0x3e, 0xde, 0x22, 0x53, 0xe4, 0x19, //
        0x81, 0x6f, 0xb7, 0xb1, 0x10, 0x31, 0x94, 0x45, //
        0x1e, 0xd6, 0xa5, 0x73, 0xa8, 0xfe, 0x62, 0x71,
    ],
    additional_2: [
        0x8f, 0x9d, 0x5c, 0x78, 0xcd, 0xab, 0xc3, 0x2e, //
        0x71, 0xac, 0x3b, 0x3c, 0x49, 0x23, 0x9c, 0xad, //
        0xdf, 0x96, 0x05, 0x32, 0x50, 0xf4, 0xfd, 0x92, //
        0x05, 0x6e, 0xfb, 0xd0, 0xbe, 0x48, 0x7d, 0x36,
    ],
    returned: [
        0x6e, 0x98, 0xa3, 0xb1, 0xf6, 0x86, 0xf6, 0xff, //
        0xa7, 0x93, 0x55, 0xc9, 0xd8, 0xa5, 0xab, 0x7f, //
        0x93, 0x31, 0x21, 0x59, 0xd5, 0x26, 0x59, 0xa2, //
        0x29, 0x83, 0x15, 0xf1, 0x00, 0x07, 0xc7, 0x1a, //
        0xda, 0xbc, 0x0b, 0x5c, 0xcb, 0x41, 0x64, 0xc0, //
        0x94, 0x9f, 0xbd, 0xb2, 0x21, 0xb4, 0x3a, 0xcd, //
        0xb6, 0x2b, 0xed, 0x30, 0x99, 0x59, 0x6f, 0x2d, //
        0x7b, 0xd5, 0xd0, 0x04, 0x81, 0x73, 0xdd, 0x23, //
        0x60, 0xa5, 0x43, 0xb2, 0x34, 0xab, 0x61, 0xa4, //
        0x41, 0xdd, 0xb9, 0x29, 0x9a, 0xf8, 0x4c, 0xa4, //
        0x5c, 0x6e, 0x61, 0x8f, 0xd5, 0x21, 0x36, 0x6d, //
        0xbf, 0x50, 0x9d, 0x4e, 0xc0, 0x61, 0x74, 0xda, //
        0x92, 0x43, 0x61, 0xd6, 0x42, 0xb1, 0x07, 0xe5, //
        0x56, 0x4a, 0xc1, 0xb3, 0x23, 0x40, 0xdd, 0x2f, //
        0x31, 0x58, 0xbf, 0x4c, 0x00, 0xbc, 0xb4, 0xdc, //
        0xf1, 0x2c, 0x6d, 0x67, 0xaf, 0x4b, 0x74, 0xee,
    ],
};

/// The answers [`hash_drbg_self_test`] runs against: [`KAT`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="hash_drbg"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the returned
/// bits is wrong, so that the self-test fails as it would on a fault in the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "hash_drbg"))]
const SELF_TEST_KAT: DrbgKat = KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "hash_drbg")]
const SELF_TEST_KAT: DrbgKat = {
    let mut kat = KAT;
    kat.returned[0] ^= 0x01;
    kat
};

/// Runs the Hash_DRBG self-test: instantiate, reseed and generate of a CAVP record over SHA-256
/// against its compiled-in output, after the SHA-256 self-test if that has not passed. If it has
/// not run when the first Hash_DRBG is created, the constructor runs it, and panics if it fails.
/// It may be run again at any time; once it has passed, DRBGs stay available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-256 self-test's error, naming SHA-256, if that self-test had not passed and fails
///   now. The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if the output differs. The module is then in the
///   error state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the Hash_DRBG self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs; see the module docs.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_rng::{hash_drbg_self_test, hash_drbg_self_test_status};
///
/// hash_drbg_self_test().expect("the Hash_DRBG self-test passes");
/// assert_eq!(hash_drbg_self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn hash_drbg_self_test() -> Result<(), SelfTestError> {
    // The KAT's hashes go through SHA-256's own gate, which would run that self-test on first use
    // too, but panic inside this KAT if it failed. Run first, its failure is an error naming it.
    // In the error state the cell refuses by itself, naming this algorithm.
    if error_state().is_none() && sha256_self_test_status() != SelfTestStatus::Passed {
        sha256_self_test()?;
    }
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&SELF_TEST_KAT)))
}

/// Where the Hash_DRBG self-test stands. A Hash_DRBG can be created only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only Hash_DRBG.
pub fn hash_drbg_self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every Hash_DRBG is created through (`new_uninitialized`, which `new_from_os` and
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
        SelfTestStatus::NotRun | SelfTestStatus::Running => match hash_drbg_self_test() {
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
        panic!("Hash_DRBG cannot be used: {help}");
    }
    panic!("Hash_DRBG cannot be used: its FIPS 140-3 self-test is {status:?}");
}

/// [`hash_drbg_self_test`]'s known-answer test over the given answers. Separate from the run so
/// that the unit tests can check that a wrong answer fails without putting the test process in the
/// error state.
fn kat_matches(kat: &DrbgKat) -> bool {
    kat.is_answered_by(HashDRBG_SHA256::new_uninitialized_ungated())
}

impl<const SEED: usize, const NONCE: usize, const INPUT: usize, const OUT: usize>
    DrbgKat<SEED, NONCE, INPUT, OUT>
{
    /// The CAVP procedure on `drbg`, which is not yet instantiated: instantiate, reseed, generate
    /// twice, and whether the second output is `returned`. The other DRBGs'
    /// self-tests run it too.
    pub(crate) fn is_answered_by(&self, mut drbg: impl SP800_90A_DRBG) -> bool {
        // The entropy inputs are seeds and the nonce is typed as one too, as the CAVP suite in
        // `tests/` types them. None of these calls can fail on these inputs, but a failure would
        // be a failed self-test.
        let seed = |bytes: &[u8]| KeyMaterial::<32>::from_bytes_as_type(bytes, KeyType::Seed);
        let (Ok(entropy), Ok(nonce), Ok(entropy_reseed)) =
            (seed(&self.entropy), seed(&self.nonce), seed(&self.entropy_reseed))
        else {
            return false;
        };
        let mut first = [0u8; OUT];
        let mut second = [0u8; OUT];
        drbg.instantiate(false, entropy, &nonce, &self.perso, SecurityStrength::_128bit).is_ok()
            && drbg.reseed(&entropy_reseed, &self.additional_reseed).is_ok()
            && drbg.generate_out(&self.additional_1, &mut first) == Ok(first.len())
            && drbg.generate_out(&self.additional_2, &mut second) == Ok(second.len())
            && second == self.returned
    }
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate. The status, the gate and the error state are
// tested by the `hash_drbg_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    #[test]
    fn every_changed_byte_fails() {
        assert_every_byte_matters(&KAT, kat_matches);
    }

    /// Each byte of the record matters, so no byte of the vector is dead weight.
    pub(crate) fn assert_every_byte_matters<
        const SEED: usize,
        const NONCE: usize,
        const INPUT: usize,
        const OUT: usize,
    >(
        kat: &DrbgKat<SEED, NONCE, INPUT, OUT>,
        matches: fn(&DrbgKat<SEED, NONCE, INPUT, OUT>) -> bool,
    ) {
        let len = 2 * SEED + NONCE + 4 * INPUT + OUT;
        for i in 0..len {
            let mut bad = *kat;
            let fields: [&mut [u8]; 8] = [
                &mut bad.entropy,
                &mut bad.nonce,
                &mut bad.perso,
                &mut bad.entropy_reseed,
                &mut bad.additional_reseed,
                &mut bad.additional_1,
                &mut bad.additional_2,
                &mut bad.returned,
            ];
            let mut j = i;
            for field in fields {
                if j < field.len() {
                    field[j] ^= 1;
                    break;
                }
                j -= field.len();
            }
            assert!(!matches(&bad), "byte {i}");
        }
    }
}
