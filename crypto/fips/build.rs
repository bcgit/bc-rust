//! Build script of `bouncycastle-fips`: the source pin of the module.
//!
//! Each boundary crate's own build script hands this one its directory, as the `links` metadata
//! `DEP_BOUNCYCASTLE_<NAME>_SRC_DIR`; this crate, also inside the boundary, is read from its own
//! directory. This script reads every one, checks that they are exactly
//! the module boundary and that the boundary is closed under normal dependencies, computes each
//! crate's source HMAC and the module HMAC over the table of them, and writes the table and a
//! record of the toolchain into `$OUT_DIR/module_table.rs`, which `src/module_table.rs` includes.
//! With `--cfg bouncycastle_fips_validated`, a module HMAC other than the published value in
//! `expected_module_hmac.hex` fails the build.
//!
//! `expected_module_hmac.hex`, beside `bouncycastle-digest`'s `Cargo.toml`, is the one file
//! compiled into the module that no row hashes: the value depends on every row. That crate
//! compiles it in, since its gates wait for the comparison; this script reads it from the
//! directory the crate hands over. It is 128 hex digits, not Rust, and this script reads it as
//! text, so nothing in it can run here or in the module. Every build reads it and fails if it is
//! anything else; only a validated build compares the value.
//!
//! The table also holds a row for each crate from crates.io inside the boundary (`getrandom` and
//! what it brings), from its pinned name, version and registry checksum. No build script can see
//! the lock file in use, so the version is fixed by `=` requirements in this crate's
//! `Cargo.toml`, which this script holds to the pins; see crypto/fips/EXTERNAL_CRATES.md.
//!
//! Each boundary crate also hands over its enabled cargo features, as
//! `DEP_BOUNCYCASTLE_<NAME>_FEATURES`; they go into the toolchain record.
//!
//! The work is done by `bouncycastle-fips-build` (`crypto/fips-build`), a build-dependency, whose
//! copy of `bouncycastle-digest` is resolved without the `fips` feature (see its `Cargo.toml`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use bouncycastle_fips_build as source_pin;
use source_pin::{BoundaryCrate, CrateFeatures, Toolchain};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");

    // The `=` requirements that fix the external crates' versions; see EXTERNAL_PINS.
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets it"));
    // This crate is inside the boundary too, so its own sources are a row of the table. For this
    // crate `read_crate` refuses a file under `src/` that it would not hash.
    println!("cargo:rerun-if-changed=src");
    let (own, own_files) = source_pin::read_crate(&manifest_dir).unwrap_or_else(|e| fail(&e));
    source_pin::check_pins(&own).unwrap_or_else(|e| fail(&e));

    let mut crates = vec![BoundaryCrate { dep_links: None, manifest: own, files: own_files }];
    let mut crate_features: Vec<CrateFeatures> = Vec::new();
    // Where the published module HMAC is: beside the manifest of the crate that compiles it in.
    let mut published: Option<PathBuf> = None;
    for (var, dir) in std::env::vars_os() {
        let Some(var) = var.to_str() else { continue };
        let Some(links) = var.strip_prefix("DEP_").and_then(|v| v.strip_suffix("_SRC_DIR")) else {
            continue;
        };
        if !links.starts_with("BOUNCYCASTLE_") {
            continue;
        }
        let dir = PathBuf::from(dir);
        // The boundary crate's own build script does not watch its `src/`, since what it prints
        // does not depend on it, so this script watches the pinned files itself.
        for watched in ["src", "Cargo.toml", "build.rs"] {
            println!("cargo:rerun-if-changed={}", dir.join(watched).display());
        }
        let (manifest, files) = source_pin::read_crate(&dir).unwrap_or_else(|e| fail(&e));
        if manifest.name == source_pin::UNHASHED_MODULE_FILE_CRATE {
            published = Some(dir.join(source_pin::UNHASHED_MODULE_FILE));
        }
        let features_var = format!("DEP_{links}_FEATURES");
        let features = std::env::var(&features_var).unwrap_or_else(|_| {
            fail(&format!(
                "`{}` set DEP_{links}_SRC_DIR but not {features_var}: its build script must also \
                 emit `cargo:features=`",
                manifest.name
            ))
        });
        crate_features.push((manifest.name.clone(), source_pin::parse_features(&features)));
        crates.push(BoundaryCrate { dep_links: Some(links.to_string()), manifest, files });
    }

    let table = source_pin::build_table(&crates).unwrap_or_else(|e| fail(&e));
    let module = source_pin::module_hmac(&table);
    // Cargo sets `CARGO_CFG_<NAME>` for every `--cfg` in RUSTFLAGS.
    println!("cargo:rerun-if-env-changed=CARGO_CFG_BOUNCYCASTLE_FIPS_VALIDATED");
    // `build_table` has refused a boundary without that crate.
    let published = published.unwrap_or_else(|| {
        fail(&format!(
            "`{}`, which holds {}, handed over no directory",
            source_pin::UNHASHED_MODULE_FILE_CRATE,
            source_pin::UNHASHED_MODULE_FILE
        ))
    });
    println!("cargo:rerun-if-changed={}", published.display());
    let text = fs::read_to_string(&published)
        .unwrap_or_else(|e| fail(&format!("{}: {e}", published.display())));
    let value = source_pin::parse_expected(&text).unwrap_or_else(|e| fail(&e));
    let expected = std::env::var_os("CARGO_CFG_BOUNCYCASTLE_FIPS_VALIDATED").map(|_| &value);
    source_pin::check_expected(&module, expected, &published).unwrap_or_else(|e| fail(&e));

    // In table order, which is bytewise by package name.
    crate_features.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let generated = source_pin::render(&table, &toolchain(crate_features));
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    fs::write(out.join("module_table.rs"), generated).expect("OUT_DIR is writable");
}

/// The toolchain record: `rustc -vV`'s version and host, Cargo's description of this build, and
/// the boundary crates' features.
///
/// The record holds what a build script can see of the flags that change the compiled module
/// without changing a hashed source file. `CARGO_ENCODED_RUSTFLAGS` is every flag rustc was given
/// for the target, wherever it came from (`RUSTFLAGS`, `build.rustflags`,
/// `target.<triple>.rustflags`): `-C target-cpu`, `-C target-feature`, a
/// `--cfg getrandom_backend` that replaces the module's entropy source, and the three FIPS cfgs.
/// It is recorded whole rather than filtered, since a filter would have to guess which flags
/// matter; it can hold paths (`--remap-path-prefix`), which is harmless in a record that is not
/// hashed. `CARGO_CFG_TARGET_FEATURE` is recorded beside it because it is what those flags
/// resolve to: `-C target-cpu=native` names no feature. The three FIPS cfgs get fields of their
/// own, from `CARGO_CFG_<NAME>`, so that `fips-info` says plainly whether the software integrity
/// test is compiled in, whether the build is held to the published constant, and whether it is
/// a fault-induction build with a known answer made wrong. Values a crate
/// inherits from the workspace's root `Cargo.toml` (edition, dependency features, profiles) and
/// `.cargo/config.toml` settings other than rustflags are not visible here; `opt_level` and
/// `profile` are the parts of a profile Cargo passes on.
fn toolchain(crate_features: Vec<CrateFeatures>) -> Toolchain {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(&rustc)
        .arg("-vV")
        .output()
        .unwrap_or_else(|e| fail(&format!("running `{} -vV`: {e}", rustc.to_string_lossy())));
    let version = String::from_utf8_lossy(&output.stdout).into_owned();
    let host = version
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or_else(|| fail("`rustc -vV` printed no host"))
        .to_string();
    // `vars_os`, not `vars`, which panics on any variable that is not valid Unicode.
    let mut features: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| {
            k.to_str()?
                .strip_prefix("CARGO_FEATURE_")
                .map(|f| f.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort();
    for cfg in ["BOUNCYCASTLE_FIPS_INTEGRITY", "BOUNCYCASTLE_FIPS_CORRUPT_KAT", "TARGET_FEATURE"] {
        println!("cargo:rerun-if-env-changed=CARGO_CFG_{cfg}");
    }
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let mut target_features: Vec<String> = std::env::var("CARGO_CFG_TARGET_FEATURE")
        .unwrap_or_default()
        .split(',')
        .filter(|f| !f.is_empty())
        .map(str::to_string)
        .collect();
    target_features.sort();
    let rustflags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_else(|_| {
        fail("CARGO_ENCODED_RUSTFLAGS is unset or not UTF-8; Cargo sets it for every build script")
    });
    Toolchain {
        rustc: version.lines().next().unwrap_or_default().to_string(),
        host,
        target: cargo_env("TARGET"),
        opt_level: cargo_env("OPT_LEVEL"),
        profile: cargo_env("PROFILE"),
        features,
        fips_integrity: std::env::var_os("CARGO_CFG_BOUNCYCASTLE_FIPS_INTEGRITY").is_some(),
        fips_validated: std::env::var_os("CARGO_CFG_BOUNCYCASTLE_FIPS_VALIDATED").is_some(),
        // A fault-induction build; a value that names no known-answer test stops the build.
        fips_corrupt_kat: source_pin::parse_corrupt_kat(
            std::env::var("CARGO_CFG_BOUNCYCASTLE_FIPS_CORRUPT_KAT").ok().as_deref(),
        )
        .unwrap_or_else(|e| fail(&e)),
        target_features,
        rustflags: source_pin::parse_encoded_rustflags(&rustflags),
        crate_features,
    }
}

/// A variable Cargo always sets for a build script.
fn cargo_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| fail(&format!("Cargo did not set {name}")))
}

/// Stops the build with `message`.
fn fail(message: &str) -> ! {
    panic!("bouncycastle-fips module source pin:\n{message}");
}
