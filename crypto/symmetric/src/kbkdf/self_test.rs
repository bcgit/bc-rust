//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for the SP 800-108 KDFs, and the status
//! that gates the iterated ones on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the KBKDF one and nothing else. FIPS 140-3 IG 10.3.A Resolution 8: "if the module
//! implements an approved KBKDF (SP 800-108), the module shall perform a CAST for this algorithm
//! covering at least one KDF option, even if the module supports multiple KBKDF options. That is,
//! at least one mode (Counter, Feedback, or Double Pipeline) with at least one PRF shall be tested
//! to cover a single KDF option." The one CAST, Counter Mode over HMAC-SHA-256, gates the three
//! modes over HMAC with SHA-2 and SHA-3 and over CMAC with AES, and over HMAC with SHA-1, which is
//! still not an approved service (`PRFInternal::FIPS_GATED`).
//!
//! It does not gate the KDF Using KMAC, which rests on the SHA-3 self-test. IG 10.3.A
//! GeneralNote3: "if a module implemented two versions of KBKDF, one using HMAC, and another using
//! KMAC, and the module self-tests the KBKDF using HMAC but not the KBKDF using KMAC, the module
//! would still need to meet the underlying KMAC CAST requirements per the requirements of this IG
//! (i.e., under the SP 800-185 section)". The SHA-3 self-test meets them, and KMAC is gated on it.
//! The other PRFs' own self-tests, HMAC's, the hash's and AES's, are likewise asked by their gates.
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. NIST CAVP "SP800-108 - KDF", CAVS 14.4,
//! `KDFCTR_gen.rsp` (in `bc-test-data`, `crypto/cavp`), `[PRF=HMAC_SHA256]`,
//! `[CTRLOCATION=BEFORE_FIXED]`, `[RLEN=32_BITS]`, `COUNT=30`: the counter as Section 4.1 of SP
//! 800-108r1 writes it, and 320 bits of output, so two iterations with the second truncated.
//!
//! # How the KAT reaches the KDF before it is available
//!
//! The KAT drives the same [`KDF_Counter`] an application would, over [`KatPRF`], which is
//! `PRF_HMAC<SHA256>` with `FIPS_GATED` false, so the KBKDF gate is not in its way. It keys HMAC
//! and hashes with SHA-256 through `bouncycastle-digest`'s public, gated types, since this crate
//! cannot reach that one's ungated ones; so [`self_test`] runs the SHA-256 and HMAC self-tests
//! first if they have not passed, and reports a failure of one as its own. If another thread puts
//! the module in the error state while the KAT runs, the KAT's next HMAC panics; the status is
//! `Failed` either way, and the panic propagates out of [`self_test`] and out of whichever
//! derivation started the run.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answer. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! A gated KDF derives only while the status reads `Passed` ([`require_passed`]). The first
//! derivation asked for before any run starts the self-test itself, so the CAST still runs before
//! the first use of the KDFs, and one asked for during the first run waits for it. A re-run reads
//! `Passed` while it runs (IG 10.3.E Resolution 5), so they stay available through one.

use crate::kbkdf::prf::sealed::{PRFInternal, Token};
use crate::kbkdf::{KDF_Counter, PRF, PRF_HMAC};
use bouncycastle_core::errors::KDFError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::KDF;
use bouncycastle_digest::hmac;
use bouncycastle_digest::sha2::{SHA256, sha256_self_test, sha256_self_test_status};

/// The KBKDF self-test status. Only [`self_test`] runs it, so only the KBKDF KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::KBKDF);

/// The inputs and output of one derivation in Counter Mode over HMAC-SHA-256, with a 32-bit
/// counter before the fixed input data.
#[derive(Clone, Copy)]
struct KbkdfKat {
    k_in: [u8; 32],
    fixed_input: [u8; 60],
    k_out: [u8; 40],
}

/// CAVP `KDFCTR_gen.rsp`, `COUNT=30` of the group in the module docs: KI, FixedInputData, KO.
const KAT: KbkdfKat = KbkdfKat {
    k_in: [
        0xc4, 0xbe, 0xdb, 0xdd, 0xb6, 0x64, 0x93, 0xe7, //
        0xc7, 0x25, 0x9a, 0x3b, 0xbb, 0xc2, 0x5f, 0x8c, //
        0x7e, 0x0c, 0xa7, 0xfe, 0x28, 0x4d, 0x92, 0xd4, //
        0x31, 0xd9, 0xcd, 0x99, 0xa0, 0xd2, 0x14, 0xac,
    ],
    fixed_input: [
        0x1c, 0x69, 0xc5, 0x47, 0x66, 0x79, 0x1e, 0x31, //
        0x5c, 0x2c, 0xc5, 0xc4, 0x7e, 0xcd, 0x3f, 0xfa, //
        0xb8, 0x7d, 0x0d, 0x27, 0x3d, 0xd9, 0x20, 0xe7, //
        0x09, 0x55, 0x81, 0x4c, 0x22, 0x0e, 0xac, 0xac, //
        0xe6, 0xa5, 0x94, 0x65, 0x42, 0xda, 0x3d, 0xfe, //
        0x24, 0xff, 0x62, 0x6b, 0x48, 0x97, 0x89, 0x8c, //
        0xaf, 0xb7, 0xdb, 0x83, 0xbd, 0xff, 0x3c, 0x14, //
        0xfa, 0x46, 0xfd, 0x4b,
    ],
    k_out: [
        0x1d, 0xa4, 0x76, 0x38, 0xd6, 0xc9, 0xc4, 0xd0, //
        0x4d, 0x74, 0xd4, 0x64, 0x0b, 0xbd, 0x42, 0xab, //
        0x81, 0x4d, 0x9e, 0x8c, 0xc2, 0x2f, 0x43, 0x26, //
        0x69, 0x52, 0x39, 0xf9, 0x6b, 0x06, 0x93, 0xf1, //
        0x2d, 0x0d, 0xd1, 0x15, 0x2c, 0xf4, 0x44, 0x30,
    ],
};

/// The answer [`self_test`] runs against: [`KAT`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="kbkdf"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the derived
/// keying material is wrong, so that the self-test fails as it would on a fault in the
/// implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "kbkdf"))]
const SELF_TEST_KAT: KbkdfKat = KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "kbkdf")]
const SELF_TEST_KAT: KbkdfKat = {
    let mut kat = KAT;
    kat.k_out[0] ^= 0x01;
    kat
};

/// Runs the KBKDF self-test: 320 bits derived in Counter Mode over HMAC-SHA-256 against their
/// compiled-in value, after the SHA-256 and HMAC self-tests if those have not passed. If it has
/// not run when the first counter, feedback or double-pipeline KDF over an HMAC with SHA-1, SHA-2
/// or SHA-3 or over a CMAC derives, that derivation runs it, and goes ahead only if it passes;
/// after a failure every such derivation returns `KDFError::SelfTestNotPassed`. It may be run again
/// at any time; once it has passed, the KDFs stay available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-256 or HMAC self-test's error, naming it, if that self-test had not passed and fails
///   now. The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if the output differs. The module is then in the
///   error state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the KBKDF self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs: its next HMAC stops.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::traits::KDF;
/// use bouncycastle_symmetric::kbkdf::{KDF_Counter_HMAC_SHA256, self_test, self_test_status};
///
/// self_test().expect("the KBKDF self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
///
/// let k_in = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::CryptographicRandom)
///     .expect("a key-derivation key");
/// KDF_Counter_HMAC_SHA256::new().derive_key::<32>(&k_in, b"fixed input").expect("available");
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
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
    STATUS.run(|| kat_matches(&SELF_TEST_KAT))
}

/// Where the KBKDF self-test stands. A KDF it gates derives only in [`SelfTestStatus::Passed`],
/// which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only KBKDF.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every derivation over a gated PRF passes through. It admits only in `Passed`. On
/// first use (`NotRun`) it runs the KBKDF self-test itself, and while another thread's first run
/// is in progress (`Running`) it waits for that run; either way it then admits or refuses on the
/// result. `Failed`, and the module error state, refuse without running anything. The refusal is
/// the status, for the caller to wrap in its own error type.
///
/// The KAT's KDF is over [`KatPRF`], which is not gated, so the run this starts never re-enters
/// the gate.
pub(in crate::kbkdf) fn require_passed() -> Result<(), SelfTestStatus> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => bouncycastle_digest::integrity::module_gate(),
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => bouncycastle_digest::integrity::module_gate(),
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => Err(e.status()),
        },
        SelfTestStatus::Failed => Err(SelfTestStatus::Failed),
    }
}

/// HMAC-SHA-256 as the PRF of the KAT's KDF only: [`PRF_HMAC`]'s own code, without the KBKDF gate.
struct KatPRF;

impl PRF for KatPRF {
    const H_LEN: usize = <PRF_HMAC<SHA256> as PRF>::H_LEN;
}

impl PRFInternal for KatPRF {
    const MAX_SECURITY_STRENGTH: SecurityStrength =
        <PRF_HMAC<SHA256> as PRFInternal>::MAX_SECURITY_STRENGTH;
    const SEED_LEN: usize = <PRF_HMAC<SHA256> as PRFInternal>::SEED_LEN;
    const NAME: &'static str = <PRF_HMAC<SHA256> as PRFInternal>::NAME;
    const FIPS_GATED: bool = false;

    type Key = <PRF_HMAC<SHA256> as PRFInternal>::Key;

    fn key<K: KeyMaterialTrait + ?Sized>(
        keys: &[&K],
        token: &Token,
    ) -> Result<Self::Key, KDFError> {
        <PRF_HMAC<SHA256> as PRFInternal>::key(keys, token)
    }

    fn prf_into(key: &Self::Key, parts: &[&[u8]], out: &mut [u8], token: &Token) -> usize {
        <PRF_HMAC<SHA256> as PRFInternal>::prf_into(key, parts, out, token)
    }
}

/// [`self_test`]'s known-answer test over the given answer: whether the derivation from
/// `kat.k_in` and `kat.fixed_input` is `kat.k_out`. Separate from the run so that the unit tests
/// can check that a wrong answer fails without putting the test process in the error state.
fn kat_matches(kat: &KbkdfKat) -> bool {
    // Neither step can fail on these inputs, but a failure would be a failed self-test.
    let Ok(k_in) = KeyMaterial::<32>::from_bytes_as_type(&kat.k_in, KeyType::CryptographicRandom)
    else {
        return false;
    };
    let mut k_out = KeyMaterial::<40>::new();
    let len = kat.k_out.len();
    KDF_Counter::<KatPRF>::new().derive_key_out(&k_in, &kat.fixed_input, len, &mut k_out) == Ok(len)
        && k_out.ref_to_bytes() == kat.k_out
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate. The status, the gate and the error state are
// tested by the `kbkdf_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    // Each byte of the record matters, so no byte of the vector is dead weight.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..KAT.k_in.len() {
            let mut bad = KAT;
            bad.k_in[i] ^= 1;
            assert!(!kat_matches(&bad), "K_IN byte {i}");
        }
        for i in 0..KAT.fixed_input.len() {
            let mut bad = KAT;
            bad.fixed_input[i] ^= 1;
            assert!(!kat_matches(&bad), "fixed input data byte {i}");
        }
        for i in 0..KAT.k_out.len() {
            let mut bad = KAT;
            bad.k_out[i] ^= 1;
            assert!(!kat_matches(&bad), "K_OUT byte {i}");
        }
    }

    // The counter's increment shows only from the second iteration on.
    #[test]
    fn the_known_answer_takes_more_than_one_iteration() {
        const { assert!(KAT.k_out.len() > KatPRF::H_LEN) };
    }
}
