//! FIPS 140-3 self-tests (cryptographic algorithm self-tests, CASTs) for bc-rust.
//!
//! **Not a validated module.** This crate runs the self-tests and reports their status; it is the
//! start of a FIPS 140-3 Security Level 1 module, not one. A validation also needs a software
//! integrity test, an approved service indicator, a defined cryptographic boundary, self-tests
//! for every approved algorithm the module offers, and a CMVP certificate.
//!
//! Each self-tested algorithm crate carries its own known-answer test and a private status cell
//! (`bouncycastle_core::fips::SelfTestStatusCell`) behind its `fips` cargo feature, so that only
//! a run of its own test can record a pass, and its gate admits a service only once that status
//! is [`SelfTestStatus::Passed`]. A gate that finds the self-test not yet run runs it there and
//! then, so each CAST runs before the first use of its algorithm whether or not the application
//! asked for it. This crate turns those features on and runs the self-tests in order. A failure
//! of any of them puts the whole module in the error state
//! (`bouncycastle_core::fips::error_state`), which every gate reads: every algorithm stops, keys
//! that already exist included, until the program restarts.
//!
//! An application that needs the self-tests depends on this crate. It may leave each self-test to
//! the first use of its algorithm, or call [`power_on_self_tests`] once at startup to run them all
//! up front and learn of a failure before doing anything else; either way it may call
//! [`run_self_tests`] again at any time. No self-test runs before `main`.
//!
//! [`SELF_TESTED`] lists the algorithms this build self-tests, in the order they run: AES, whose
//! CAST is `bouncycastle_symmetric::aes::self_test`, then three-key Triple-DES, whose CAST is
//! `bouncycastle_symmetric::tdes::self_test`. Two-key Triple-DES, offered for legacy decryption
//! only, is outside the self-tests and their gates. Both CASTs come with the one `fips` feature of
//! `bouncycastle-symmetric`, so every build of this crate runs both.
//!
//! # Usage Examples
//!
//! Power on once, first thing in `main`, and stop if it fails (without it, the first AES or
//! three-key Triple-DES key runs its algorithm's self-test, and a failure there refuses that key
//! and every later one):
//!
//! ```
//! use bouncycastle_fips::power_on_self_tests;
//!
//! if let Err(e) = power_on_self_tests() {
//!     eprintln!("FIPS 140-3 self-tests failed: {e:?}");
//!     std::process::exit(1);
//! }
//! ```
//!
//! Re-run the CASTs on demand -- the periodic self-test of IG 10.3.E -- and report each
//! algorithm's status; services stay usable while it runs:
//!
//! ```
//! use bouncycastle_fips::{SELF_TESTED, power_on_self_tests, run_self_tests, self_test_status};
//!
//! power_on_self_tests().expect("self-tests pass");
//! let result = run_self_tests();
//! for algorithm in SELF_TESTED {
//!     println!("{}: {:?}", algorithm.name(), self_test_status(*algorithm));
//! }
//! result.expect("self-tests pass again");
//! ```
//!
//! `examples/crypto_officer.rs` runs the whole flow. `README.md` beside this crate's manifest is
//! a one-page design note: the decisions behind the layout, the gate and error-state model, the
//! scope and what is deferred.
//!
//! # Requirements
//!
//! Read from *Implementation Guidance for FIPS 140-3 and the Cryptographic Module Validation
//! Program* (NIST CMVP), last update 2026-11-20, downloaded 2026-12-02 from
//! <https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>.
//! The self-test section is **IG 10.3.A, "Cryptographic Algorithm Self-Test Requirements"**
//! (last modified 2026-11-20); bracketed numbers are the ISO/IEC 19790:2012 shall-statements the
//! IG quotes.
//!
//! When:
//! * A CAST is performed "prior to the first operational use of the cryptographic algorithm"
//!   (§7.10.3.2 [10.27]), and pass or fail is decided by the module "without external controls,
//!   externally provided input [test] text vectors, expected output results, or operator
//!   intervention" (§7.10.1 [10.01], [10.02]): vectors and answers are compiled in.
//! * The CAST of an algorithm runs before *any* of its services is used, even one with a
//!   different mode or key size (GeneralNote4: an AES GCM CAST covering GCM and ECB "shall be
//!   performed prior to the first use of either of these algorithms").
//! * Re-running is the periodic self-test (IG 10.3.E). "At security levels 1 and 2, acceptable
//!   means for initiating the periodic self-tests include a provided service, resetting,
//!   rebooting or power cycling." A repeated CAST "may be run in the background without the need
//!   for inhibiting data output" (Resolution 5), so [`run_self_tests`] leaves services available.
//!
//! What, for AES and Triple-DES (IG 10.3.A Resolution 1, "for symmetric-key algorithms, such as
//! SKIPJACK, Triple-DES, or AES"):
//! * An encryption and a decryption function are each "separately self-tested" (1.a, 1.b); for
//!   the decryption KAT "the data could be the encrypted value computed during the encryption
//!   test".
//! * AES only: the forward cipher and the inverse cipher are each self-tested at least once
//!   (1.c); "Typically, the following modes support the inverse function within the decryption
//!   mode: ECB, CBC, XTS, KW, KWP." Not Triple-DES, because "every approved Triple-DES mode
//!   involves running both a forward and an inverse application of the underlying DES
//!   algorithm".
//! * At least one authenticated mode "for each underlying algorithm implementation (i.e. AES and
//!   Triple-DES)" (1.d), by its hierarchy: "(i) A CAST for one of the following AES authenticated
//!   encryption modes is required if implemented: GCM, CCM, CMAC or GMAC. A CAST for Triple-DES
//!   CMAC is required if this mode is implemented"; a CAST of (i) covers KW/KWP (ii) and the
//!   unauthenticated modes (iii). bc-rust implements Triple-DES CMAC and TKW.
//! * "Note1: The Triple-DES and SKIPJACK algorithms are approved algorithms only for legacy
//!   decryption so only a CAST for decryption is required." IG C.M lists two- and three-key
//!   TDEA decryption, unwrapping and CMAC verification as legacy use.
//! * The smallest approved key length the module supports (§7.10.3.2 [10.29]), and one an
//!   approved service uses (GeneralNote5).
//!
//! On failure:
//! * A known-answer test whose output differs from the known answer "shall fail" (§7.10.3.2
//!   [10.28]).
//! * "If a cryptographic module fails a self-test, the module shall enter an error state"
//!   (AS10.07, as NIST SP 800-140 (March 2020) Section 6.10 gives it): the whole module, not the
//!   failed algorithm alone. Data output "shall be inhibited while performing manual entry,
//!   pre-operational self-tests, software/firmware loading and zeroisation; or when the
//!   cryptographic module is in an error state" (AS03.07, SP 800-140 Section 6.3).
//! * How a module leaves the error state is in AS10.08 to AS10.11, which neither the IG nor SP
//!   800-140 quotes (ISO/IEC 19790:2012 is not freely available). Project decision (2026-11-10):
//!   a failure of any self-test stops every self-tested algorithm, existing keys included, and
//!   only a restart of the program leaves the error state.
//!
//! # Known-answer vectors
//!
//! Each CAST's inputs and expected outputs are constants compiled into the algorithm crate that
//! runs it ([10.01] above); no vector file is read. Each is taken from a NIST source -- a CAVP or
//! ACVP vector set, or a specification's worked example -- named with the file, group and case
//! (or section) it was copied from, and checked against that source. The CASTs of this build, in
//! the order they run, with the requirement each check meets:
//!
//! | CAST | Checks | Requirement | Vector source |
//! |---|---|---|---|
//! | AES | AES-128-GCM authenticated encryption | 1.a, 1.c (forward), 1.d(i) | CAVP `gcmEncryptExtIV128.rsp`, `[Keylen = 128] [IVlen = 96] [PTlen = 128] [AADlen = 128] [Taglen = 128]`, `Count = 0` |
//! | | AES-128-GCM authenticated decryption of the same CT and tag | 1.b | the same case |
//! | | AES-128-CBC decryption, four blocks | 1.c (inverse) | SP 800-38A Appendix F.2.2, `CBC-AES128.Decrypt` |
//! | Triple-DES | three-key TDEA-CBC encryption, two blocks | 1.a | CAVP `TCBCMMT3.rsp`, `[ENCRYPT]`, `COUNT = 1` |
//! | | three-key TDEA-CBC decryption, two blocks | 1.b, Note1 | CAVP `TCBCMMT3.rsp`, `[DECRYPT]`, `COUNT = 1` |
//! | | three-key TDEA-CMAC generation, 36-byte message | 1.d(i) | ACVP `CMAC-TDES` `vsId = 4014545`, `tgId = 6`, `tcId = 41` |
//! | | three-key TDEA-CMAC verification: the tag is accepted, a changed tag is not | 1.d(i), IG C.M | ACVP `CMAC-TDES` `vsId = 4014545`, `tgId = 15`, `tcId = 173` |
//!
//! AES-128 and three-key TDEA are the smallest key lengths ([10.29]). The module docs of
//! `bouncycastle_symmetric::aes::self_test` and `bouncycastle_symmetric::tdes::self_test` (private
//! modules; read them in the source) give the download each vector came from.
//!
//! # Feature unification
//!
//! Cargo unifies a package's features across everything built together, so `cargo build
//! --workspace` / `cargo test --workspace`, which build this crate, build every algorithm crate
//! with its `fips` feature on, as does `--all-features`. The features are additive: because a gate
//! runs its self-test on first use, every other test of those crates passes with the gates on.
//! Building one crate on its own (`-p`) leaves them off, unless it asks for them.
//!
//! # Memory Usage
//!
//! The state is a byte per self-tested algorithm and one for the module error state, all in
//! `static`s. The stack the self-tests use is that of the CASTs they run.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **Not a validated module.** See the top of this page.
//! * **The gates are build-wide.** Cargo turns a feature on for the whole build if any one
//!   dependency asks for it, so once anything in a program depends on this crate, every service
//!   of a self-tested algorithm, in every library in that program, goes through its gate. The
//!   first key of each algorithm, wherever it is made, runs that algorithm's self-test, and if it
//!   fails, that library's key constructor returns the error and the whole module is in the error
//!   state. To find out at startup rather than in whichever library encrypts first, call
//!   [`power_on_self_tests`] first, before starting threads or initialising libraries.
//! * **One module per process, and per copy of `bouncycastle-core`.** The statuses and the error
//!   state are process-global `static`s. A program that links two versions of
//!   `bouncycastle-core` has two independent sets, and a failure in one does not stop the other.
//! * **The error state is permanent.** After a failure, an existing key or worker of a
//!   self-tested algorithm panics on its next operation, including in code that does not expect a
//!   panic. Under `panic = "abort"` that ends the process; under unwinding, code that catches the
//!   panic must not treat the operation as having produced output.
//! * **Anyone can stop the module.** `bouncycastle_core::fips::enter_error_state` is public so
//!   that any crate can report a failure. Nothing can clear it or record a pass, but any code in
//!   the process can stop every self-tested algorithm with it.
//! * **The self-tests detect a faulty implementation**, not misuse: they say nothing about how
//!   keys, nonces or IVs are chosen.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

pub use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm};

use bouncycastle_core::fips::error_state;

/// The algorithms whose self-tests this build runs, in the order they run.
pub const SELF_TESTED: &[SelfTestedAlgorithm] =
    &[SelfTestedAlgorithm::AES, SelfTestedAlgorithm::TDES];

/// One algorithm crate's self-test entry point.
struct SelfTest {
    algorithm: SelfTestedAlgorithm,
    /// Runs the algorithm's CAST; a failure enters the module error state.
    run: fn() -> Result<(), SelfTestError>,
    /// The algorithm's current status.
    status: fn() -> SelfTestStatus,
}

/// The algorithm crates' self-tests, in the order of [`SELF_TESTED`].
const SELF_TESTS: &[SelfTest] = &[
    SelfTest {
        algorithm: SelfTestedAlgorithm::AES,
        run: bouncycastle_symmetric::aes::self_test,
        status: bouncycastle_symmetric::aes::self_test_status,
    },
    SelfTest {
        algorithm: SelfTestedAlgorithm::TDES,
        run: bouncycastle_symmetric::tdes::self_test,
        status: bouncycastle_symmetric::tdes::self_test_status,
    },
];

/// Runs the self-test of every algorithm in [`SELF_TESTED`] that has not passed yet. Optional,
/// since each gate runs its algorithm's self-test on first use; call it once at startup, before
/// creating any service of those algorithms, to run them all up front and stop on a failure.
/// Calling it again after it succeeded, or after first use has run them, does nothing.
///
/// # Errors
///
/// [`SelfTestError::KnownAnswerMismatch`] for the first algorithm whose self-test fails; the
/// module is then in the error state until the program restarts. In the error state,
/// [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`] for the algorithm whose failure
/// entered it, without running anything. A call made while another thread is running a self-test
/// waits for that run and reports its result, so concurrent calls all succeed or all fail.
pub fn power_on_self_tests() -> Result<(), SelfTestError> {
    run(true)
}

/// Runs every CAST in [`SELF_TESTED`] again, whether or not it passed before: the on-demand
/// periodic self-test (FIPS 140-3 IG 10.3.E). Services stay available while it runs (IG 10.3.E
/// Resolution 5). It cannot clear a failure; only a restart does.
///
/// # Errors
///
/// As [`power_on_self_tests`].
pub fn run_self_tests() -> Result<(), SelfTestError> {
    run(false)
}

/// The current status of `algorithm`'s self-test. An algorithm this build does not self-test
/// (not in [`SELF_TESTED`]) is always [`SelfTestStatus::NotRun`]. Once any self-test has failed,
/// every algorithm in [`SELF_TESTED`] reports [`SelfTestStatus::Failed`].
pub fn self_test_status(algorithm: SelfTestedAlgorithm) -> SelfTestStatus {
    SELF_TESTS
        .iter()
        .find(|t| t.algorithm == algorithm)
        .map_or(SelfTestStatus::NotRun, |t| (t.status)())
}

/// [`power_on_self_tests`] (`skip_passed`) and [`run_self_tests`].
fn run(skip_passed: bool) -> Result<(), SelfTestError> {
    // The module error state, whoever entered it: report the algorithm that failed first.
    if let Some(failed) = error_state() {
        return Err(SelfTestError::NotPassed(failed, SelfTestStatus::Failed));
    }
    for t in SELF_TESTS {
        if skip_passed && (t.status)() == SelfTestStatus::Passed {
            continue;
        }
        // A failing self-test enters the module error state itself, which stops every algorithm.
        (t.run)()?;
    }
    Ok(())
}

// `SELF_TESTS` is private, and an entry of it missing from `SELF_TESTED`, or the other way round,
// would be skipped by `self_test_status` or by the runs without any public call noticing.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_tests_are_the_self_tested_algorithms_in_order() {
        assert!(SELF_TESTS.iter().map(|t| t.algorithm).eq(SELF_TESTED.iter().copied()));
    }
}
