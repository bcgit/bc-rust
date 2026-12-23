//! A fixture crate on disk, and `dev_scripts/fips_module_hmac.py` run over it.

// Each test binary that includes this module uses only some of it.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The package name of every fixture crate.
pub const PACKAGE: &str = "bouncycastle-kat-files";

/// A fresh fixture crate in the directory `name` of the test binary `test`, with `cargo_toml`
/// as its manifest, a `build.rs`, `src/lib.rs` and `src/z/mod.rs`, and a lock file beside them
/// that lists it alone, which is all the script needs of a lock for a crate without
/// dependencies.
pub fn fixture(test: &str, name: &str, cargo_toml: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test).join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap();
    }
    fs::create_dir_all(dir.join("src/z")).unwrap();
    fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    fs::write(dir.join("build.rs"), "fn main() {}\n").unwrap();
    fs::write(dir.join("src/lib.rs"), "mod z;\n").unwrap();
    fs::write(dir.join("src/z/mod.rs"), "pub fn z() {}\n").unwrap();
    fs::write(
        dir.join("Cargo.lock"),
        format!("version = 4\n\n[[package]]\nname = \"{PACKAGE}\"\nversion = \"0.0.0\"\n"),
    )
    .unwrap();
    dir
}

/// The minimal manifest of a fixture crate.
pub fn plain_manifest() -> String {
    format!("[package]\nname = \"{PACKAGE}\"\n")
}

/// `dev_scripts/fips_module_hmac.py` over the fixture crate in `dir` and its lock file. A test
/// that needs the script fails where there is no `python3`.
pub fn run_script(dir: &Path) -> Output {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dev_scripts/fips_module_hmac.py");
    Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg("--lock")
        .arg(dir.join("Cargo.lock"))
        .arg(dir)
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "python3 not run ({e}): install python3, which this test needs to run the script"
            )
        })
}
