//! A copy of one of the test programs' workspaces (`tests/consumers`, `tests/approved_mode`) under
//! `CARGO_TARGET_TMPDIR`, for a test to build with a nested `cargo`, so that the build leaves
//! nothing in the source tree: Cargo writes the workspace's `Cargo.lock` beside its manifest, and
//! stable Cargo has no flag to put it elsewhere.

use std::fs;
use std::path::{Path, PathBuf};

/// Copies the workspace in `tests/<name>` to `dst`, replacing what was there, with every
/// `path = "..."` in its manifests made absolute, so that the path dependencies still name the
/// crates of this checkout, and with this checkout's `Cargo.lock`, so that `cargo --offline`
/// resolves the copy to the versions the workspace is locked to (Cargo drops the packages the
/// copy does not use). Returns `dst`.
pub fn copy_workspace(name: &str, dst: &Path) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join(name);
    if dst.exists() {
        fs::remove_dir_all(dst).unwrap();
    }
    copy_tree(&src, dst);
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::copy(repo.join("Cargo.lock"), dst.join("Cargo.lock")).unwrap();
    dst.to_path_buf()
}

/// Copies the files under `src` to `dst`, but any `Cargo.lock` or `target`, rewriting the
/// manifests' paths.
fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let (from, to) = (entry.path(), dst.join(&name));
        if name == "Cargo.lock" || name == "target" {
            continue;
        }
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&from, &to);
        } else if name == "Cargo.toml" {
            fs::write(&to, absolute_paths(&fs::read_to_string(&from).unwrap(), src)).unwrap();
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

/// `manifest` with each `path = "<relative>"` replaced by the absolute path it names from `dir`.
fn absolute_paths(manifest: &str, dir: &Path) -> String {
    const KEY: &str = "path = \"";
    let mut out = String::new();
    let mut rest = manifest;
    while let Some(at) = rest.find(KEY) {
        let start = at + KEY.len();
        let end = start + rest[start..].find('"').expect("a closed path string");
        let absolute = dir.join(&rest[start..end]).canonicalize().unwrap();
        out.push_str(&rest[..at]);
        // Debug formatting quotes the path as a TOML basic string, backslashes escaped.
        out.push_str(&format!("path = {:?}", absolute.to_str().unwrap()));
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}
