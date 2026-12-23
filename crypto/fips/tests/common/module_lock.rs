//! The lock file of a program that uses the module alone, for the independent script.
//!
//! The workspace's `Cargo.lock` is one lock for every member, and it lists the optional
//! dependencies that any member turns on, dev-dependencies included. Since `pkix` brought in
//! `proptest`, that turns on `getrandom`'s `sys_rng` feature (`dep:rand_core`), so the workspace's
//! lock lists `rand_core` under `getrandom` although no program built from this workspace compiles
//! it in. `dev_scripts/fips_module_hmac.py` takes every dependency in a crates.io package's lock
//! entry as inside the boundary, so over the workspace's lock it would print a `rand_core` row.
//! The tests run it over the lock Cargo resolves for a package that depends on
//! `bouncycastle-fips` and nothing else, as a program's own lock would be.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The workspace's `Cargo.lock` trimmed by Cargo to a package that depends only on
/// `bouncycastle-fips`, made in `dir` (a directory of its own) and returned. The crates it keeps
/// are at the workspace lock's versions: `cargo update --workspace` updates only the package
/// itself and drops what nothing depends on. `repo` is the repository root.
pub fn module_lock(repo: &Path, dir: &Path) -> PathBuf {
    if dir.exists() {
        fs::remove_dir_all(dir).unwrap();
    }
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/lib.rs"), "").unwrap();
    let fips = repo.join("crypto/fips").canonicalize().unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"fips-module-lock\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             publish = false\n\n[dependencies]\nbouncycastle-fips = {{ path = {:?} }}\n\n\
             [workspace]\n",
            fips.to_str().unwrap()
        ),
    )
    .unwrap();
    let lock = dir.join("Cargo.lock");
    fs::copy(repo.join("Cargo.lock"), &lock).unwrap();
    let output = Command::new(env!("CARGO"))
        .args(["update", "--workspace", "--offline", "--quiet", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .output()
        .expect("cargo runs");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    lock
}
