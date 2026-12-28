//! Build script for the FIPS 140-3 module source pin. It hashes nothing.
//!
//! It exists so that Cargo's `links` key lets it hand this crate's manifest directory to the crate
//! that combines the module (`bouncycastle-fips`), which reads it as `DEP_BOUNCYCASTLE_SYMMETRIC_SRC_DIR` in
//! its own build script and does the HMAC there. What it prints does not depend on the contents of
//! `src/`, so it re-runs only when `Cargo.toml` or `build.rs` changes; the combining script
//! watches the pinned files itself.
//!
//! It also hands over this crate's enabled cargo features, which the combining crate records.
//!
//! And it emits `cfg(bouncycastle_asm_wide)` when the compiler is Rust 1.89 or later, the first
//! release with the VAES, VPCLMULQDQ and AVX-512 target features and intrinsics on stable. The
//! `asm` module's code for the x86-64 tiers that need them compiles only under it, so a 1.88
//! build, the workspace's minimum, still builds and runs the AES-NI tier. For that it reads
//! `rustc --version` and nothing else, runs again when `RUSTC` changes, and stops the build
//! if the version cannot be read: a build that left the wide tiers out without saying so would
//! be a different module under the same sources.

use std::process::Command;

/// The first release that has what the wide tiers use.
const WIDE_FROM: (u32, u32) = (1, 89);

fn main() {
    println!("cargo:rustc-check-cfg=cfg(bouncycastle_asm_wide)");
    println!("cargo:rerun-if-env-changed=RUSTC");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = Command::new(&rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| major_minor(&text));
    let Some(version) = version else {
        panic!(
            "bouncycastle-symmetric: `{} --version` gave no `rustc <major>.<minor>` to choose \
             the x86-64 AES tiers by",
            rustc.to_string_lossy()
        );
    };
    if version >= WIDE_FROM {
        println!("cargo:rustc-cfg=bouncycastle_asm_wide");
    }

    // `cargo:src_dir=...` is exported to dependents as `DEP_BOUNCYCASTLE_SYMMETRIC_SRC_DIR`.
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("Cargo always sets CARGO_MANIFEST_DIR");
    println!("cargo:src_dir={manifest_dir}");

    // `cargo:features=...` is exported as `DEP_BOUNCYCASTLE_SYMMETRIC_FEATURES`: this crate's cargo
    // features as Cargo unified them for this build, lower case with `-`, sorted and
    // comma-separated. `vars_os`, not `vars`, which panics on any variable that is not Unicode.
    let mut features: Vec<String> = std::env::vars_os()
        .filter_map(|(var, _)| {
            var.to_str()?
                .strip_prefix("CARGO_FEATURE_")
                .map(|f| f.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort();
    println!("cargo:features={}", features.join(","));

    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=build.rs");
}

/// `(major, minor)` from `rustc 1.89.0 (29483883e 2025-08-04)` and its nightly and beta forms.
fn major_minor(text: &str) -> Option<(u32, u32)> {
    let version = text.strip_prefix("rustc ")?.split_whitespace().next()?;
    let mut parts = version.split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}
