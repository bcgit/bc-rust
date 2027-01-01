//! A check that Cargo builds every test file of a crate.
//!
//! A test program of several files, `tests/<name>/main.rs`, builds only the files its `mod`
//! lines reach: one that is added without a line holds tests that no run reports as missing.
//!
//! The check reads the crate's source directory, as it was named when the calling test was
//! built. In the copy of the tree `cargo mutants` builds that is the copy. A test program run
//! where the sources are gone fails, saying so, rather than pass having read nothing. A packaged
//! crate does not get there: this crate is not published, so the package's tests do not build.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Panics, naming them, if files under `manifest_dir`'s `tests/` are not built: those of a
/// program directory (one that holds a `main.rs`) that its `mod` lines do not reach, and any
/// other file below `tests/` that holds a `#[test]` and that no program reaches.
///
/// A `mod` line counts whatever `#[cfg]` is on it, so the answer is the same in every feature
/// set. Only `mod` lines that are not indented are read, which is where rustfmt leaves the ones
/// outside an inline module. The files directly under `tests/` are programs of their own, which
/// Cargo finds unless the manifest turns `autotests` off; that is refused.
///
/// The caller passes `env!("CARGO_MANIFEST_DIR")`.
pub fn assert_every_test_file_is_built(manifest_dir: &str) {
    let unbuilt = unbuilt_test_files(Path::new(manifest_dir));
    assert!(
        unbuilt.is_empty(),
        "no test program builds these files; each needs a `mod` line in the `main.rs` of its directory: {unbuilt:?}"
    );
}

/// What [`assert_every_test_file_is_built`] refuses, relative to `manifest_dir`.
pub fn unbuilt_test_files(manifest_dir: &Path) -> Vec<PathBuf> {
    let manifest = read(&manifest_dir.join("Cargo.toml"));
    assert!(
        !manifest.lines().any(|line| line.trim_start().starts_with("autotests")),
        "{}: with `autotests` set, Cargo may not build the files directly under tests/",
        manifest_dir.display()
    );
    let tests = manifest_dir.join("tests");
    let mut files = Vec::new();
    rust_files(&tests, &mut files);
    assert!(!files.is_empty(), "{} holds no Rust file", tests.display());

    // Cargo's own search: `tests/*.rs` and `tests/*/main.rs`.
    let is_program = |file: &Path| {
        let dir = file.parent().unwrap();
        dir == tests || (file.ends_with("main.rs") && dir.parent() == Some(&tests))
    };
    let mut built = BTreeSet::new();
    for file in files.iter().filter(|file| is_program(file)) {
        reach(file, file.parent().unwrap(), &mut built);
    }
    let in_program_dir = |file: &Path| {
        file.ancestors().any(|dir| dir.parent() == Some(&tests) && dir.join("main.rs").is_file())
    };
    let holds_a_test = |file: &Path| read(file).lines().any(|line| line.trim() == "#[test]");
    files
        .into_iter()
        .filter(|file| !built.contains(&canonical(file)))
        .filter(|file| in_program_dir(file) || holds_a_test(file))
        .map(|file| file.strip_prefix(manifest_dir).unwrap().to_path_buf())
        .collect()
}

/// Adds `file` and every file its `mod` lines reach to `built`. `mod_dir` is where a `mod` line
/// of `file` without a `#[path]` looks.
fn reach(file: &Path, mod_dir: &Path, built: &mut BTreeSet<PathBuf>) {
    if !built.insert(canonical(file)) {
        return;
    }
    let mut path = None;
    for line in read(file).lines() {
        if let Some(rest) = line.strip_prefix("#[path = \"") {
            path = rest.strip_suffix("\"]").map(|p| file.parent().unwrap().join(p));
        }
        let Some(name) =
            line.trim_start_matches("pub ").strip_prefix("mod ").and_then(|l| l.strip_suffix(';'))
        else {
            continue;
        };
        // A file named by a `#[path]`, and a `mod.rs`, look for their own modules beside them.
        let (named, beside) = (path.take(), mod_dir.join(name).join("mod.rs"));
        if let Some(next) = named.or_else(|| beside.is_file().then_some(beside)) {
            reach(&next, next.parent().unwrap(), built);
        } else {
            let next = mod_dir.join(format!("{name}.rs"));
            // A module that is missing is the compiler's to report, where its `cfg` is on.
            if next.is_file() {
                reach(&next, &mod_dir.join(name), built);
            }
        }
    }
}

fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| {
        panic!("cannot list {}, where this test was built from: {e}", dir.display())
    });
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
    files.sort();
}

fn read(file: &Path) -> String {
    fs::read_to_string(file).unwrap_or_else(|e| {
        panic!("cannot read {}, where this test was built from: {e}", file.display())
    })
}

fn canonical(file: &Path) -> PathBuf {
    file.canonicalize().unwrap_or_else(|e| panic!("cannot find {}: {e}", file.display()))
}
