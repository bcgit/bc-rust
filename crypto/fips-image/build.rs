//! Build script for the FIPS 140-3 module source pin. It hashes nothing.
//!
//! It exists so that Cargo's `links` key lets it hand this crate's manifest directory to the crate
//! that combines the module (`bouncycastle-fips`), which reads it as `DEP_BOUNCYCASTLE_FIPS_IMAGE_SRC_DIR` in
//! its own build script and does the HMAC there. What it prints does not depend on the contents of
//! `src/`, so it re-runs only when `Cargo.toml` or `build.rs` changes; the combining script
//! watches the pinned files itself.
//!
//! It also hands over this crate's enabled cargo features, which the combining crate records.

fn main() {
    // `cargo:src_dir=...` is exported to dependents as `DEP_BOUNCYCASTLE_FIPS_IMAGE_SRC_DIR`.
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("Cargo always sets CARGO_MANIFEST_DIR");
    println!("cargo:src_dir={manifest_dir}");

    // `cargo:features=...` is exported as `DEP_BOUNCYCASTLE_FIPS_IMAGE_FEATURES`: this crate's cargo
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
