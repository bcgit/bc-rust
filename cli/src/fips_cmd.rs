//! The FIPS 140-3 self-tests, with the cli's `fips` cargo feature: the pre-operational run every
//! invocation makes before anything else, argument parsing included (so `--help`, `--version`
//! and usage errors also need it to pass), what `main` reports for a self-test that fails later,
//! the `fips-self-test` subcommand that runs every CAST on demand, and `fips-info`.
//!
//! The run at startup is `bouncycastle_fips::pre_operational_self_tests()`: the software
//! integrity test (only in a binary built with `--cfg bouncycastle_fips_integrity`) and the
//! module integrity check (only with `--cfg bouncycastle_fips_validated`), each behind the
//! SHA-512 and HMAC self-tests its HMAC-SHA-512 needs. A binary built with neither runs nothing
//! at startup. Every other CAST is a conditional self-test (ISO/IEC 19790:2012 Section 7.10.3.2
//! [10.27], quoted in the `bouncycastle-fips` crate docs) and runs at the first use of its
//! algorithm, through that algorithm's gate, so a command runs the CASTs of what it uses. Each
//! `bc-rust` invocation is a new process, so "rebooting" the module is running the command
//! again.

use crate::error::CliError;
use crate::helpers::{println_stdout, write_stdout};
use bouncycastle::core::fips::error_state;
use bouncycastle_fips::{
    MODULE_HMAC_LEN, ModuleInfo, SELF_TESTED, SelfTestError, SelfTestStatus, SelfTestedAlgorithm,
    external_crates, module_info, module_table, pre_operational_self_tests, run_self_tests,
    self_test_status, toolchain,
};

/// Runs the pre-operational self-tests and returns [`CliError::SelfTestFailed`], saying which
/// failed, if they do not pass, or if the module is already in the error state; nothing else
/// runs after a failure, not even argument parsing. The one thing a failure leaves is status
/// output: if the command asked for was `fips-info`, its lines that need no service of the
/// module are written first ([`print_info`]).
pub fn pre_operational() -> Result<(), CliError> {
    pre_operational_self_tests().map_err(|e| {
        if fips_info_requested() {
            // The failure is what is reported, whatever became of the lines.
            let _ = print_info(None);
        }
        CliError::SelfTestFailed(format!(
            "FIPS 140-3 pre-operational self-tests failed: {}
No command was run; every service of the module is refused in this process.",
            describe(e)
        ))
    })
}

/// What `main` reports for the thread that ran the command, given what it returned (`Err` if it
/// panicked). A self-test that fails at the first use of its algorithm, or a pair-wise
/// consistency test, puts the module in the error state and stops the command where it stood:
/// by an error of the command's own, or, from a constructor that returns no `Result` (a hash, a
/// Hash_DRBG), by a panic. Either is reported as [`CliError::SelfTestFailed`], naming the
/// self-test, so that a failed self-test has one exit status whenever it fails.
///
/// # Panics
/// If the command panicked and the module is not in the error state.
pub fn outcome(joined: std::thread::Result<Result<(), CliError>>) -> Result<(), CliError> {
    match (joined, error_state()) {
        (Ok(Ok(())), _) => Ok(()),
        // Reported already, by `pre_operational` or `fips-self-test`.
        (Ok(Err(e @ CliError::SelfTestFailed(_))), _) => Err(e),
        (_, Some(failed)) => Err(CliError::SelfTestFailed(format!(
            "FIPS 140-3 self-test failed: {}
The command was stopped; every service of the module is refused in this process.",
            describe(SelfTestError::NotPassed(failed, SelfTestStatus::Failed))
        ))),
        (Ok(Err(e)), None) => Err(e),
        (Err(_), None) => panic!("CLI thread panicked"),
    }
}

/// `fips-self-test`: runs every CAST, whether or not this process has run it (the integrity
/// tests ran at its startup), and prints one `<algorithm>: <status>` line per self-tested algorithm on stdout, in the order
/// they run. A binary built without `--cfg bouncycastle_fips_integrity` prints
/// `software integrity: not compiled in` in that test's place, so that its absence shows.
/// Returns [`CliError::SelfTestFailed`] if any fails.
pub fn fips_self_test_cmd() -> Result<(), CliError> {
    let result = run_self_tests();
    let written = print_statuses();
    // A failed self-test is what is reported, whatever became of the lines.
    result.map_err(|e| {
        CliError::SelfTestFailed(format!("FIPS 140-3 self-tests failed: {}", describe(e)))
    })?;
    written
}

/// The lines of `fips-self-test`.
fn print_statuses() -> Result<(), CliError> {
    for algorithm in SelfTestedAlgorithm::ALL {
        if SELF_TESTED.contains(&algorithm) {
            println_stdout(&format!("{}: {:?}", algorithm.name(), self_test_status(algorithm)))?;
        } else if algorithm == SelfTestedAlgorithm::SoftwareIntegrity {
            println_stdout(&format!("{}: not compiled in", algorithm.name()))?;
        }
    }
    Ok(())
}

/// Whether the subcommand is `fips-info`: the first argument that is not an option, read from
/// the raw arguments because clap does not parse them after a failed self-test.
fn fips_info_requested() -> bool {
    std::env::args_os()
        .skip(1)
        .find(|a| !a.to_string_lossy().starts_with('-'))
        .is_some_and(|a| a == "fips-info")
}

/// `fips-info`: prints the module table, the module HMAC, the external crates and the toolchain
/// record on stdout, in the format of `bouncycastle_fips::ModuleInfo`; then one
/// `self-test <algorithm>: <status>` line per self-test of this build, in the order of
/// `bouncycastle_fips::SELF_TESTED`, with its status in this process as the lines are written;
/// and last `program.approved-mode on` from the approved-mode `bc-rust-fips` or `off` from
/// `bc-rust`.
///
/// The statuses show what an invocation that uses no other algorithm has run: the
/// pre-operational self-tests of startup, and SHA-512 and HMAC, which the module HMAC printed
/// above is computed with; every other CAST is `NotRun`.
///
/// The last line is the program's own: the toolchain record's `approved-only` feature says only
/// that `bouncycastle-fips`'s `approved` module was compiled, and a workspace build unifies it on
/// for `bc-rust` too.
///
/// In the error state the module HMAC, which is an HMAC-SHA-512, cannot be computed: the other
/// lines are printed, with `module-hmac not computed: the module is in the error state` in its
/// place and every status `Failed`, and the command fails as for any failed self-test.
pub fn fips_info_cmd() -> Result<(), CliError> {
    // The first use of HMAC-SHA-512 in this process unless the integrity test ran at startup:
    // its gate runs the SHA-512 and HMAC self-tests.
    match module_info() {
        Ok(info) => print_info(Some(info.module_hmac)),
        Err(e) => {
            print_info(None)?;
            Err(CliError::SelfTestFailed(format!(
                "the module HMAC could not be computed: {}",
                describe(e)
            )))
        }
    }
}

/// The lines of `fips-info`. Without `module_hmac` it calls no service of the module: the
/// table, the external crates and the toolchain record are constants of the build, a
/// status is read from its cell, and the AES engine is what the CPU and the cap allow.
fn print_info(module_hmac: Option<[u8; MODULE_HMAC_LEN]>) -> Result<(), CliError> {
    let info = ModuleInfo {
        table: module_table(),
        module_hmac: module_hmac.unwrap_or([0; MODULE_HMAC_LEN]),
        external: external_crates(),
        toolchain: toolchain(),
    };
    let mut text = info.to_string();
    if module_hmac.is_none() {
        let not_computed = "module-hmac not computed: the module is in the error state";
        text = text
            .lines()
            .map(|line| if line.starts_with("module-hmac ") { not_computed } else { line })
            .flat_map(|line| [line, "\n"])
            .collect();
    }
    write_stdout(text.as_bytes())?;
    for algorithm in SELF_TESTED {
        println_stdout(&format!(
            "self-test {}: {:?}",
            algorithm.name(),
            self_test_status(*algorithm)
        ))?;
    }
    // What this process runs AES on, after `BC_AES_ENGINE`; naming it runs no service.
    println_stdout(&format!("aes.engine {}", bouncycastle_fips::aes_engine::engine_name()))?;
    if let Some(refusal) = bouncycastle_fips::aes_engine::engine_refusal() {
        println_stdout(&format!("aes.engine-refusal {refusal}"))?;
    }
    // The hardware tiers compiled in, which the `asm` feature, the target and the compiler
    // decide: a process runs one of them or the portable engine.
    let built = bouncycastle_fips::aes_engine::HARDWARE_TIERS;
    println_stdout(&format!(
        "aes.engine-built {}",
        if built.is_empty() {
            "portable".to_string()
        } else {
            format!("portable {}", built.join(" "))
        }
    ))?;
    println_stdout(if cfg!(bc_approved_only) {
        "program.approved-mode on"
    } else {
        "program.approved-mode off"
    })
}

/// The error in words, naming the algorithm, and for AES in a process whose `BC_AES_ENGINE`
/// named no engine it can run, that cause.
fn describe(e: SelfTestError) -> String {
    let text = describe_error(e);
    let aes = matches!(
        e,
        SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::AES)
            | SelfTestError::NotPassed(SelfTestedAlgorithm::AES, _)
    );
    match bouncycastle_fips::aes_engine::engine_refusal() {
        Some(refusal) if aes => format!("{text}: {refusal}"),
        _ => text,
    }
}

/// The error in words, naming the algorithm.
fn describe_error(e: SelfTestError) -> String {
    match e {
        SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::SoftwareIntegrity) => {
            bouncycastle::digest::integrity::FAILURE_HELP.to_string()
        }
        SelfTestError::KnownAnswerMismatch(a) => {
            format!("the {} self-test produced a wrong answer", a.name())
        }
        SelfTestError::NotPassed(a, SelfTestStatus::Failed) => {
            format!("the module is in the error state since the {} self-test failed", a.name())
        }
        SelfTestError::NotPassed(a, status) => {
            format!("the {} self-test has not passed (status {status:?})", a.name())
        }
        // `SelfTestError` is `#[non_exhaustive]`.
        other => format!("{other:?}"),
    }
}
