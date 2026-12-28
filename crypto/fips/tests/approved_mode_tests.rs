//! The approved-mode switch end to end, on `tests/approved_mode`, a program that powers on and
//! prints the module info of the bouncycastle-fips it links: a build without `approved-only` and
//! a build with it embed the same module table, module HMAC and external crates, and their
//! toolchain records differ only in `toolchain.features`, which names `approved-only` in the
//! second. The switch selects what is compiled and never changes a file the source pin hashes.
//!
//! Each build is a separate `cargo` run of the program's own workspace, so its features never
//! reach this crate's own build. It builds a copy of that workspace (`common/nested_workspace.rs`),
//! so that its lock file is not written into the source tree.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

#[path = "common/nested_workspace.rs"]
mod nested_workspace;

/// The manifest of the program's copy, made once per test run.
fn manifest() -> &'static Path {
    static WORKSPACE: OnceLock<PathBuf> = OnceLock::new();
    WORKSPACE.get_or_init(|| {
        let dst = Path::new(env!("CARGO_TARGET_TMPDIR")).join("approved-mode-workspace");
        nested_workspace::copy_workspace("approved_mode", &dst).join("Cargo.toml")
    })
}

/// The program's output with `features`, which must build and run. Every build shares one
/// target directory (Cargo locks it, and keeps each feature set's artifacts apart).
fn run(features: &str) -> String {
    let output = Command::new(env!("CARGO"))
        .args(["run", "--quiet", "--offline", "--manifest-path"])
        .arg(manifest())
        .arg("--target-dir")
        .arg(Path::new(env!("CARGO_TARGET_TMPDIR")).join("approved-mode-target"))
        .args(["--features", features])
        // The program's flags, not whatever this test run was built with.
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTFLAGS")
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "features `{features}`: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn full_and_approved_builds_embed_the_same_module_info_but_the_feature_line() {
    let full = run("");
    let approved = run("approved-only");
    let full: Vec<&str> = full.lines().collect();
    let approved: Vec<&str> = approved.lines().collect();

    // The source pin is there: the table, the module HMAC and the external crates.
    let pin_len = full.iter().position(|l| l.starts_with("toolchain.")).unwrap();
    assert_eq!(pin_len, bouncycastle_fips::module_table().len() + 1 + 4, "{full:?}");
    assert!(full[pin_len - 5].starts_with("module-hmac "), "{full:?}");

    // Every line is equal, line for line, except the features of bouncycastle-fips itself.
    assert_eq!(full.len(), approved.len());
    let differing: Vec<(&str, &str)> =
        full.iter().zip(&approved).filter(|(f, a)| f != a).map(|(f, a)| (*f, *a)).collect();
    assert_eq!(
        differing,
        [(
            "toolchain.features alloc asm default std",
            "toolchain.features alloc approved-only asm default std"
        )]
    );
}
