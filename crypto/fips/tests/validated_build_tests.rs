//! A validated build, end to end: `tests/consumers/validated`, built in release with
//! `--cfg bouncycastle_fips_integrity` and `--cfg bouncycastle_fips_validated`, installed, and run.
//! Every gate of such a program refuses until the application has made a start-up call, and a
//! table with another module HMAC puts the module in the error state, whoever runs the check
//! over it. With the second `cfg` alone nothing builds.
//!
//! `#[ignore]`d, because a validated build needs `expected_module_hmac.hex` to hold the module
//! HMAC of this checkout, and until a version is frozen any change to a module crate makes it
//! stale. CI writes the value of its checkout into its copy of that file and then runs
//!
//! ```text
//! cargo test -p bouncycastle-fips --test validated_build_tests -- --ignored
//! ```
//!
//! This test binary itself is built with neither `cfg`: its own slot is empty.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

use bouncycastle_fips::module_table;

#[path = "common/nested_workspace.rs"]
mod nested_workspace;

// Its `main` is the example's, not this test's.
#[allow(dead_code)]
#[path = "../examples/install_integrity_hmac.rs"]
mod installer;

const PACKAGE: &str = "fips-consumer-validated";

/// Builds the program with `flags`, from a copy of its workspace of its own named `name`.
fn build(name: &str, flags: &str) -> (Output, PathBuf) {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR")).join("validated-build-tests");
    let workspace = nested_workspace::copy_workspace("consumers", &tmp.join(name));
    let target = tmp.join(format!("{name}-target"));
    let output = Command::new(env!("CARGO"))
        .args(["build", "--release", "--quiet", "--offline", "-p", PACKAGE, "--manifest-path"])
        .arg(workspace.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        // The program's flags, not whatever this test run was built with.
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", flags)
        .output()
        .expect("cargo runs");
    (output, target.join("release").join(PACKAGE))
}

/// A fresh copy of the program as built, its slot empty, private to the test `name`.
fn copy_of_program(name: &str) -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    let built = BUILT.get_or_init(|| {
        let flags = "--cfg bouncycastle_fips_integrity --cfg bouncycastle_fips_validated";
        let (output, program) = build("both", flags);
        assert!(
            output.status.success(),
            "a validated build failed; does expected_module_hmac.hex hold the module HMAC of this \
             checkout?\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        program
    });
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("validated-build-tests/run").join(name);
    fs::create_dir_all(&dir).unwrap();
    let program = dir.join(PACKAGE);
    fs::copy(built, &program).unwrap();
    program
}

fn install(program: &Path) {
    installer::install(program.to_str().unwrap()).unwrap();
}

fn run(program: &Path, args: &[&str]) -> Output {
    // ETXTBSY: see `run` in two_consumers_tests.rs.
    loop {
        match Command::new(program).args(args).output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            output => return output.unwrap(),
        }
    }
}

/// The text of `expected_module_hmac.hex`, `bouncycastle-digest`'s, without its line end.
fn published() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../digest/expected_module_hmac.hex");
    fs::read_to_string(path).unwrap().trim_end().to_string()
}

/// An installed copy of the program, named `name`, whose embedded table was changed in the first
/// byte of its first row before the value was installed.
fn program_with_a_changed_table(name: &str) -> PathBuf {
    let hmac = &module_table()[0].hmac[..];
    let program = copy_of_program(name);
    let mut image = fs::read(&program).unwrap();
    let found: Vec<usize> =
        (0..=image.len() - hmac.len()).filter(|&at| image[at..].starts_with(hmac)).collect();
    assert!(!found.is_empty(), "the table is in the file");
    for at in found {
        image[at] ^= 1;
    }
    fs::write(&program, image).unwrap();
    install(&program);
    program
}

/// Runs `scenario` in an installed copy of the program: its assertions hold.
fn scenario_holds(scenario: &str) {
    let program = copy_of_program(scenario);
    install(&program);
    let output = run(&program, &[scenario, &published()]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8_lossy(&output.stdout), format!("{scenario} ok\n"));
}

/// `start` fails with `error`, and every service is refused after it.
fn start_up_fails(program: &Path, error: &str) {
    fails(program, "start", error);
}

/// The scenario `call`, which prints the error of one call, fails with `error`, and every
/// service is refused after it.
fn fails(program: &Path, call: &str, error: &str) {
    fails_given(program, &[call], error);
}

/// [`fails`] for a scenario that takes arguments.
fn fails_given(program: &Path, call: &[&str], error: &str) {
    let output = run(program, call);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), format!("{error}\n"), "{stderr}");
}

#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn first_use_is_refused_until_a_start_up_call() {
    scenario_holds("first-use");
}

#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn every_start_up_call_starts_the_module() {
    scenario_holds("power-on");
    scenario_holds("on-demand");
}

#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn start_up_calls_and_services_on_several_threads() {
    scenario_holds("threads");
}

#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn a_table_with_another_module_hmac_is_a_failure_for_good() {
    scenario_holds("wrong-hmac");
}

/// The check is public, and takes the table from its caller: over no rows it fails as over wrong
/// ones, and opens no gate.
#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn the_check_run_over_no_rows_is_a_failure_for_good() {
    scenario_holds("empty-table");
}

#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn the_check_run_over_a_copy_of_the_table_is_the_start_up_calls() {
    scenario_holds("own-table");
}

/// The check runs the software integrity test first, so in a program with an empty slot it
/// fails on that, right as its table is.
#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn the_check_run_directly_needs_the_software_integrity_test_too() {
    fails(&copy_of_program("check"), "check", "KnownAnswerMismatch(SoftwareIntegrity)");
}

#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn an_empty_slot_fails_start_up() {
    start_up_fails(&copy_of_program("empty-slot"), "KnownAnswerMismatch(SoftwareIntegrity)");
}

/// The embedded table changed before the value is installed, so that the software integrity test
/// passes: only the module integrity check can refuse the program. (The published constant is
/// not changed here: the compiler puts it in instructions, so its bytes are in no one place.)
#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn a_changed_table_in_the_program_fails_start_up() {
    start_up_fails(&program_with_a_changed_table("table"), "KnownAnswerMismatch(ModuleIntegrity)");
}

/// The check is public, so other code in such a program can pass it first, over the rows as they
/// were built. The start-up call compares the program's own table all the same.
#[test]
#[ignore = "needs expected_module_hmac.hex to match this checkout"]
fn a_changed_table_fails_start_up_after_the_check_has_passed_over_other_rows() {
    let first = module_table()[0].hmac[0].to_string();
    fails_given(
        &program_with_a_changed_table("table-after-check"),
        &["rows-as-built-then-start", &first],
        "KnownAnswerMismatch(ModuleIntegrity)",
    );
}

/// Needs no value: the build stops before anything compares one.
#[test]
#[ignore = "builds a program"]
fn a_validated_build_without_the_integrity_test_does_not_build() {
    let (output, _) = build("validated-alone", "--cfg bouncycastle_fips_validated");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("needs `--cfg bouncycastle_fips_integrity` as well"), "{stderr}");
}
