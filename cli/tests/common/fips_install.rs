//! A `bc-rust` built with the software integrity test compiled in
//! (`--cfg bouncycastle_fips_integrity`), and copies of it with its binary HMAC written, for the
//! FIPS tests of `cli` and `cli-fips`. Such a binary refuses to run until the post-link tool has
//! written that value. The installer is the one `bouncycastle-fips` ships,
//! crypto/fips/examples/install_integrity_hmac.rs, included here by path, as in
//! crypto/fips/tests/two_consumers_tests.rs. It refuses a program without the test marker, which
//! has a slot at most and no test.
//!
//! Also fault-induction builds (`--cfg bouncycastle_fips_corrupt_kat`), in which the first use
//! of one algorithm fails on a real known-answer mismatch.
//!
//! The test process itself is built without the `cfg`, so its own HMAC-SHA-512 is available to
//! compute the value.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

#[path = "../../../crypto/fips/examples/install_integrity_hmac.rs"]
mod installer;

/// The repository root.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Builds `package`'s binary `bin` with `features` (none if empty) and the integrity test compiled
/// in, once per test program, in a target directory of its own (the `cfg` changes every crate's
/// flags, so it cannot share the workspace's), and returns it. Its slot is empty: as built, it
/// refuses to run.
pub fn built_with_integrity(package: &str, bin: &str, features: &str) -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let flags = "--cfg bouncycastle_fips_integrity";
        build(package, bin, features, flags, "fips-integrity-target")
    })
}

/// Builds `package`'s binary `bin` with `features` (none if empty) as a fault-induction build,
/// `--cfg 'bouncycastle_fips_corrupt_kat="<algorithm>"'`, in which `algorithm`'s compiled-in
/// known answer is wrong; once per test program and algorithm, in a target directory of its own.
/// That algorithm's self-test fails, at its first use or in `fips-self-test`.
pub fn built_with_corrupt_kat(
    package: &str,
    bin: &str,
    features: &str,
    algorithm: &str,
) -> PathBuf {
    static BUILT: Mutex<BTreeMap<String, PathBuf>> = Mutex::new(BTreeMap::new());
    // Held through the build, so that two tests asking for one algorithm build it once.
    let mut built = BUILT.lock().unwrap_or_else(|e| e.into_inner());
    let program = built.entry(algorithm.to_string()).or_insert_with(|| {
        let flags = format!("--cfg bouncycastle_fips_corrupt_kat=\"{algorithm}\"");
        build(package, bin, features, &flags, &format!("fips-corrupt-kat-{algorithm}-target"))
    });
    program.clone()
}

/// `package`'s binary `bin`, built with `features` and `rustflags` in the target directory
/// `target_name` under this test program's own.
fn build(package: &str, bin: &str, features: &str, rustflags: &str, target_name: &str) -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join(target_name);
    let mut cargo = Command::new(env!("CARGO"));
    // The versions this test run was built with, from the workspace's `Cargo.lock` as it is, and
    // nothing from the network.
    cargo.args(["build", "--quiet", "--locked", "--offline", "-p", package, "--bin", bin]);
    if !features.is_empty() {
        cargo.args(["--features", features]);
    }
    let status = cargo
        .arg("--manifest-path")
        .arg(repo().join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        // The program's flags, not whatever this test run was built with.
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", rustflags)
        .status()
        .expect("cargo runs");
    assert!(status.success(), "building {package} with `{rustflags}` failed");
    target.join("debug").join(bin)
}

/// A copy of `program`, private to the test program and to `name`, with its binary HMAC written
/// by the shipped installer.
pub fn installed(program: &Path, name: &str) -> PathBuf {
    let path = copy_of(program, name);
    install(&path).expect("an ELF file with the integrity test and one slot");
    path
}

/// Writes the binary HMAC of the program at `path` into its slot, with the shipped installer.
///
/// # Errors
/// The installer's sentence, with the file untouched, if the program was not built with the
/// software integrity test (it names `NoTestMarker`): a value written into a slot that nothing
/// reads would pass for an installed program.
pub fn install(path: &Path) -> Result<(), String> {
    installer::install(path.to_str().expect("a UTF-8 path"))
}

/// A copy of `program` as it is, private to the test program and to `name`.
pub fn copy_of(program: &Path, name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("fips-cli-tests")
        .join(env!("CARGO_CRATE_NAME"))
        .join(name);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(program.file_name().unwrap());
    fs::copy(program, &path).unwrap();
    path
}

/// Flips the low bit of the byte of `path` at `at`.
pub fn flip_byte(path: &Path, at: usize) {
    let mut bytes = fs::read(path).unwrap();
    bytes[at] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

/// Asserts that `stdout` is what `fips-info` writes from a module in the error state: the
/// record without the module HMAC, which the module can no longer compute, and no status but
/// `Failed`.
pub fn assert_fips_info_of_a_failed_module(stdout: &[u8]) {
    let info = String::from_utf8_lossy(stdout);
    assert!(
        info.contains("\nmodule-hmac not computed: the module is in the error state\n"),
        "{info}"
    );
    assert!(info.contains("\ntoolchain.rustc ") && info.contains(": Failed\n"), "{info}");
    assert!(!info.contains(": Passed") && !info.contains(": NotRun"), "{info}");
    assert!(info.contains("\nprogram.approved-mode o"), "{info}");
}
