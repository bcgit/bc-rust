//! The build-time half of `bouncycastle-fips`'s module source pin: the per-crate source HMACs,
//! the closure check, the table, the module HMAC, and the generated file that embeds them.
//!
//! Used only by the build script of `bouncycastle-fips`, which supplies the I/O (environment,
//! files, `rustc -vV`); every function here other than [`read_crate`] is a function of its
//! arguments, so the tests can feed it inputs directly. It is a crate of its own, and uses the
//! standard library, because it runs only at build time; `Cargo.toml` says why it cannot be part
//! of the build script.
//!
//! The definitions are those of the FIPS module integrity issue, sections "Per-crate source HMAC"
//! and "The table and the module HMAC"; `dev_scripts/fips_module_hmac.py` implements them
//! independently, and `bouncycastle-fips` recomputes the module HMAC at run time with its own
//! copy of [`module_hmac`].
//!
//! # Usage Examples
//!
//! ```
//! use bouncycastle_fips_build::{crate_hmac, SourceFile};
//!
//! let files = [
//!     SourceFile { path: "src/lib.rs".into(), bytes: b"//! A crate.\r\n".to_vec() },
//!     SourceFile { path: "Cargo.toml".into(), bytes: b"[package]\n".to_vec() },
//! ];
//! let mut reversed = files.clone();
//! reversed.reverse();
//! // The order of the files does not matter, nor does CRLF against LF.
//! assert_eq!(crate_hmac(&files), crate_hmac(&reversed));
//! ```
//!
//! # Memory Usage
//!
//! Build time only: it holds every file of the crate it hashes in memory at once.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * The key is public. The values are a fingerprint of the sources that anyone can recompute,
//!   and pin nothing against someone who can change both the sources and the published constant.
//! * This crate and the build script that calls it are in no row of the table they make. They
//!   are build tooling outside the pin, trusted as the compiler is.
//! * [`check_no_include`] reads lines, not Rust; see there for what that leaves.
//! * [`parse_manifest`] reads the subset of TOML that Cargo manifests use, and refuses what it
//!   does not understand (multi-line strings, renamed dependencies, dependencies given by a
//!   dotted key or an inline table from outside their table) rather than miss a dependency.

#![forbid(unsafe_code)]
#![forbid(missing_docs)]

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::MACGenerator;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha2::SHA512;

/// The HMAC key of every per-crate source HMAC and of the module HMAC: the binary HMAC's key.
/// Public, by design.
pub const MODULE_HMAC_KEY: &[u8; 41] = bouncycastle_fips_image::KEY;

/// The length of a per-crate source HMAC and of the module HMAC: HMAC-SHA-512's output.
pub const HMAC_LEN: usize = 64;

/// [`MODULE_HMAC_KEY`] as an HMAC-SHA-512 key.
fn hmac_key() -> HMACKey<SHA512> {
    // 41 bytes fit a 64-byte KeyMaterial, so this cannot fail.
    let material = KeyMaterial::<64>::from_bytes_as_type(MODULE_HMAC_KEY, KeyType::MACKey)
        .expect("a 41-byte key fits 64 bytes");
    // The key is a public string, so the strength check a key normally gets is beside the
    // point; with it skipped, a MACKey-tagged key cannot be refused.
    HMACKey::<SHA512>::from_key_material_allow_weak(&material)
        .expect("a MACKey-tagged key is accepted without the strength check")
}

/// The module HMAC of `table`: HMAC-SHA-512 under [`MODULE_HMAC_KEY`] over the rows in the order
/// given, each encoded as the package name, a zero byte, and the 64 hash bytes. [`build_table`]
/// gives the rows in the canonical order, bytewise by package name.
pub fn module_hmac(table: &[TableRow]) -> [u8; HMAC_LEN] {
    let key = hmac_key();
    let mut mac = key.create_generator();
    for (package, hmac) in table {
        mac.do_update(package.as_bytes());
        mac.do_update(&[0]);
        mac.do_update(hmac);
    }
    mac.do_final()
}

/// The module boundary: this crate's own package, [`MODULE_CRATE`], and the normal-dependency
/// closure of its family crates (`bouncycastle-digest`, `-symmetric`, `-rng`, `-ec`, `-modexp` and
/// `-pqc`, whose algorithms it self-tests, and `-hybrid`, built from them, with their `fips`
/// feature; `cargo tree -e normal`), in table order. Each family crate is in it whole, its non-approved algorithms included. Every
/// one but [`MODULE_CRATE`] is a direct dependency of `bouncycastle-fips`, in its `Cargo.toml`,
/// and has a `links` key; [`check_closure`] holds the two lists and the closure to each other.
pub const BOUNDARY: [&str; 11] = [
    "bouncycastle-core",
    "bouncycastle-digest",
    "bouncycastle-ec",
    "bouncycastle-fips",
    "bouncycastle-fips-image",
    "bouncycastle-hybrid",
    "bouncycastle-modexp",
    "bouncycastle-pqc",
    "bouncycastle-rng",
    "bouncycastle-symmetric",
    "bouncycastle-utils",
];

/// The module's own crate, whose build script makes the table. Its row is read from the build
/// script's own `CARGO_MANIFEST_DIR`, not from `links` metadata, so it needs no `links` key.
/// [`read_crate`] is stricter with it than with the others: every file under its `src/` must be
/// a hashed one.
pub const MODULE_CRATE: &str = "bouncycastle-fips";

/// The one file compiled into the module that no row hashes, relative to the directory of
/// [`UNHASHED_MODULE_FILE_CRATE`]: the published module HMAC, which is computed from the table
/// that crate's row is part of, so hashing it would make the value depend on itself.
///
/// It is not Rust: 128 lowercase hex digits and a line end ([`parse_expected`]), so nothing in
/// it can be code, and a changed value can only make the comparison fail. It is outside `src/`.
/// [`UNHASHED_MODULE_INCLUDE_SOURCE`] reads it with [`UNHASHED_MODULE_INCLUDE`] and the build
/// script of [`MODULE_CRATE`] with `fs::read_to_string`. `dev_scripts/fips_module_hmac.py`
/// names the same file.
pub const UNHASHED_MODULE_FILE: &str = "expected_module_hmac.hex";

/// The crate that holds [`UNHASHED_MODULE_FILE`], beside its `Cargo.toml`, and compares the
/// module HMAC of a validated build with it: the gates that wait for the comparison are in this
/// crate and those that depend on it.
pub const UNHASHED_MODULE_FILE_CRATE: &str = "bouncycastle-digest";

/// The one use of `include_str!` or `include_bytes!` that [`check_no_include`] lets through, in
/// [`UNHASHED_MODULE_INCLUDE_SOURCE`] of [`UNHASHED_MODULE_FILE_CRATE`] only: the one that reads
/// [`UNHASHED_MODULE_FILE`].
pub const UNHASHED_MODULE_INCLUDE: &str = "include_str!(\"../expected_module_hmac.hex\")";

/// The file of [`UNHASHED_MODULE_FILE_CRATE`] that [`UNHASHED_MODULE_INCLUDE`] is let through
/// in.
pub const UNHASHED_MODULE_INCLUDE_SOURCE: &str = "src/integrity.rs";

/// The one `include!` that [`check_no_include`] lets through outside test-only code, in
/// `src/module_table.rs` of [`MODULE_CRATE`] only: the one that reads the file [`render`]
/// writes, which holds the table, the pins and the toolchain record and no other code. The
/// build script and this crate, which make that file, are build tooling the pin does not
/// cover, as it does not cover the compiler.
pub const GENERATED_TABLE_INCLUDE: &str =
    "include!(concat!(env!(\"OUT_DIR\"), \"/module_table.rs\"))";

/// The file of [`MODULE_CRATE`] that [`GENERATED_TABLE_INCLUDE`] is let through in.
pub const GENERATED_TABLE_SOURCE: &str = "src/module_table.rs";

/// The start of every `env!` that [`check_no_include`] lets through: a variable Cargo sets for
/// the crate it compiles (its version, from the manifest), not one the builder chooses.
pub const CARGO_ENV: &str = "env!(\"CARGO_";

/// One crate from crates.io inside the module boundary, pinned by version and registry checksum
/// (crypto/fips/EXTERNAL_CRATES.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalPin {
    /// The package name.
    pub name: &'static str,
    /// The exact version. `bouncycastle-fips`'s `Cargo.toml` asks for it with `=`, which
    /// [`check_pins`] holds to this value.
    pub version: &'static str,
    /// The `checksum` of the package in `Cargo.lock`: the SHA-256 of the `.crate` file, as 64
    /// lowercase hex digits.
    pub checksum: &'static str,
}

/// The crates from outside this project in the boundary's normal-dependency closure, in table
/// order: the closure of [`BOUNDARY`] over the lock of a program that uses the module alone, every
/// target included (crypto/fips/EXTERNAL_CRATES.md, on why not the workspace's whole lock).
/// `bouncycastle-rng` depends on `getrandom`, which brings the other three (`r-efi` on UEFI
/// only). They carry no `links` key or build script of ours, so the table holds their name,
/// version and checksum instead of a source HMAC; see [`external_hmac`]. A boundary crate may
/// depend directly on any of them.
pub const EXTERNAL_PINS: [ExternalPin; 4] = [
    ExternalPin {
        name: "cfg-if",
        version: "1.0.5",
        checksum: "4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600",
    },
    ExternalPin {
        name: "getrandom",
        version: "0.4.4",
        checksum: "5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f",
    },
    ExternalPin {
        name: "libc",
        version: "0.2.191",
        checksum: "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a",
    },
    ExternalPin {
        name: "r-efi",
        version: "7.2.0",
        checksum: "985ede7b27e96936c369ba18787c9178af0ef38d130792fc88e936242a7071c4",
    },
];

/// The length of a registry checksum: SHA-256's output.
pub const CHECKSUM_LEN: usize = 32;

/// The table value of an external crate: HMAC-SHA-512 under [`MODULE_HMAC_KEY`] over the package
/// name, a zero byte, the version, a zero byte and the 32 checksum bytes.
pub fn external_hmac(name: &str, version: &str, checksum: &[u8; CHECKSUM_LEN]) -> [u8; HMAC_LEN] {
    let key = hmac_key();
    let mut mac = key.create_generator();
    mac.do_update(name.as_bytes());
    mac.do_update(&[0]);
    mac.do_update(version.as_bytes());
    mac.do_update(&[0]);
    mac.do_update(checksum);
    mac.do_final()
}

/// A checksum as `Cargo.lock` writes it, 64 lowercase hex digits, as bytes.
///
/// # Errors
/// If `hex` is not 64 lowercase hex digits.
pub fn parse_checksum(hex: &str) -> Result<[u8; CHECKSUM_LEN], String> {
    let digits = hex.as_bytes();
    let valid = |c: &u8| c.is_ascii_digit() || (b'a'..=b'f').contains(c);
    if digits.len() != 2 * CHECKSUM_LEN || !digits.iter().all(valid) {
        return Err(format!("`{hex}` is not 64 lowercase hex digits"));
    }
    let nibble = |c: u8| if c.is_ascii_digit() { c - b'0' } else { c - b'a' + 10 };
    let mut out = [0u8; CHECKSUM_LEN];
    for (byte, pair) in out.iter_mut().zip(digits.chunks(2)) {
        *byte = nibble(pair[0]) << 4 | nibble(pair[1]);
    }
    Ok(out)
}

/// The table rows of [`EXTERNAL_PINS`], in their order.
pub fn external_rows() -> Vec<TableRow> {
    EXTERNAL_PINS
        .iter()
        .map(|p| {
            let checksum = parse_checksum(p.checksum).expect("EXTERNAL_PINS checksums are valid");
            (p.name.to_string(), external_hmac(p.name, p.version, &checksum))
        })
        .collect()
}

/// Checks that `bouncycastle-fips`'s own manifest asks for every crate of [`EXTERNAL_PINS`] with
/// the requirement `=<version>`, so that Cargo resolves exactly the pinned versions; and that it
/// asks for no other version of them.
///
/// # Errors
/// Every disagreement found, one per line.
pub fn check_pins(fips_manifest: &Manifest) -> Result<(), String> {
    let mut errors = Vec::new();
    for pin in EXTERNAL_PINS {
        let wanted = format!("={}", pin.version);
        let reqs: Vec<&str> = fips_manifest
            .requirements
            .iter()
            .filter(|(name, _)| name == pin.name)
            .map(|(_, req)| req.as_str())
            .collect();
        if reqs.is_empty() {
            errors.push(format!(
                "`{}` is pinned to {} (EXTERNAL_PINS in crypto/fips-build/src/lib.rs), \
                 but bouncycastle-fips's Cargo.toml does not ask for it: add `{} = \"{wanted}\"` \
                 under [target.'cfg(any())'.dependencies]",
                pin.name, pin.version, pin.name
            ));
        }
        for req in reqs.into_iter().filter(|r| *r != wanted) {
            errors.push(format!(
                "bouncycastle-fips's Cargo.toml asks for `{} = \"{req}\"`, but it is pinned to \
                 `{wanted}` (EXTERNAL_PINS in crypto/fips-build/src/lib.rs); a new \
                 version needs both changed, and its checksum from Cargo.lock",
                pin.name
            ));
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
}

/// What the closure check needs from a boundary crate's `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// `[package] name`.
    pub name: String,
    /// `[package] links`, if any.
    pub links: Option<String>,
    /// The names of its normal dependencies, target-specific ones included, in manifest order.
    /// Dev- and build-dependencies are not part of the module.
    pub normal_deps: Vec<String>,
    /// The version requirements of those normal dependencies that give one, as (name,
    /// requirement), in manifest order.
    pub requirements: Vec<(String, String)>,
}

/// One hashed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Its path relative to the crate directory, `/`-separated.
    pub path: String,
    /// Its bytes as on disk, before CRLF is turned into LF.
    pub bytes: Vec<u8>,
}

/// One boundary crate as the build script found it.
#[derive(Debug, Clone)]
pub struct BoundaryCrate {
    /// The `<LINKS>` of the `DEP_<LINKS>_SRC_DIR` variable that named its directory; `None` for
    /// [`MODULE_CRATE`], which the build script reads from its own directory.
    pub dep_links: Option<String>,
    /// What its `Cargo.toml` says.
    pub manifest: Manifest,
    /// Its hashed files, as [`read_crate`] reads them ([`is_hashed_source`]), in any order.
    pub files: Vec<SourceFile>,
}

/// One row of the table: a package name and its per-crate source HMAC.
pub type TableRow = (String, [u8; HMAC_LEN]);

/// What the build records of the toolchain beside the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    /// The first line of `rustc -vV`, e.g. `rustc 1.91.0 (f8297e351 2025-10-28)`.
    pub rustc: String,
    /// The `host:` line of `rustc -vV`.
    pub host: String,
    /// Cargo's `TARGET`.
    pub target: String,
    /// Cargo's `OPT_LEVEL`.
    pub opt_level: String,
    /// Cargo's `PROFILE`: `debug` or `release`, whichever the profile built inherits from.
    pub profile: String,
    /// The enabled cargo features of `bouncycastle-fips`, lower case with `-`, sorted.
    pub features: Vec<String>,
    /// Whether the build has `--cfg bouncycastle_fips_integrity`: the software integrity test.
    pub fips_integrity: bool,
    /// Whether the build has `--cfg bouncycastle_fips_validated`: the published module HMAC.
    pub fips_validated: bool,
    /// The algorithms named by `--cfg bouncycastle_fips_corrupt_kat="<algorithm>"`, whose
    /// known-answer tests the build made fail, from [`parse_corrupt_kat`]; empty in every build
    /// but a fault-induction one.
    pub fips_corrupt_kat: Vec<String>,
    /// Cargo's `CARGO_CFG_TARGET_FEATURE`: the target features enabled, which `-C target-cpu`
    /// and `-C target-feature` change, sorted.
    pub target_features: Vec<String>,
    /// The flags of Cargo's `CARGO_ENCODED_RUSTFLAGS`, in order: what `RUSTFLAGS`,
    /// `build.rustflags` and `target.<triple>.rustflags` gave rustc.
    pub rustflags: Vec<String>,
    /// Each boundary crate's enabled cargo features, as its build script reported them, with
    /// the crates in table order; all but [`MODULE_CRATE`], whose own are `features`.
    pub crate_features: Vec<CrateFeatures>,
}

/// One boundary crate's enabled cargo features: its package name, and the features lower case
/// with `-`, sorted.
pub type CrateFeatures = (String, Vec<String>);

/// The flags in Cargo's `CARGO_ENCODED_RUSTFLAGS`: separated by the unit separator `0x1f`, so
/// that a flag may hold spaces. An empty value is no flags.
pub fn parse_encoded_rustflags(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value.split('\x1f').map(str::to_string).collect()
}

/// The values `--cfg bouncycastle_fips_corrupt_kat="<algorithm>"` may take: the algorithms whose
/// self-test has a known answer that the cfg makes wrong. Each is the name in that algorithm's
/// `self_test.rs`, and in the workspace's `check-cfg`.
pub const CORRUPTIBLE_KATS: [&str; 18] = [
    "sha256", "sha512", "aes", "pbkdf2", "kbkdf", "hash_drbg", "hmac_drbg", "ctr_drbg", "ecdsa",
    "ed25519", "ed448", "rsa", "slhdsa", "lms", "mlkem", "mlkem_lowmemory", "mldsa",
    "mldsa_lowmemory",
];

/// The algorithms `--cfg bouncycastle_fips_corrupt_kat` names, from Cargo's
/// `CARGO_CFG_BOUNCYCASTLE_FIPS_CORRUPT_KAT` (`None` if unset): the values joined by `,`, in
/// Cargo's order. No cfg is no algorithms.
///
/// # Errors
/// A value that is not one of [`CORRUPTIBLE_KATS`], and the cfg with no value (an empty
/// variable): either would corrupt nothing, and a test run under it would pass for having tested
/// nothing.
pub fn parse_corrupt_kat(value: Option<&str>) -> Result<Vec<String>, String> {
    let Some(value) = value else { return Ok(Vec::new()) };
    value
        .split(',')
        .map(|name| {
            if CORRUPTIBLE_KATS.contains(&name) {
                Ok(name.to_string())
            } else {
                Err(format!(
                    "`--cfg bouncycastle_fips_corrupt_kat` names {name:?}, which has no \
                     known-answer test to corrupt; it takes one of {CORRUPTIBLE_KATS:?}, as in \
                     `--cfg 'bouncycastle_fips_corrupt_kat=\"sha256\"'`"
                ))
            }
        })
        .collect()
}

/// The features in a boundary crate's `cargo:features=` value: comma-separated, as its build
/// script writes them. Sorted, and an empty value is no features.
pub fn parse_features(value: &str) -> Vec<String> {
    let mut features: Vec<String> =
        value.split(',').filter(|f| !f.is_empty()).map(str::to_string).collect();
    features.sort();
    features
}

/// Whether a file named `name` (its last path component) under a crate's `src/` is hashed: its
/// name ends in `.rs` and does not start with `.`.
///
/// The hashed files of a crate are `Cargo.toml`, `build.rs`, and the regular files under `src/`,
/// at any depth, that this accepts; everything else is ignored, so that an editor's swap, backup
/// or lock file (`.x.rs.swp`, `x.rs~`, `.#x.rs`) or a merge's `x.rs.orig` changes no row.
/// `dev_scripts/fips_module_hmac.py` defines the same set. A file a source reaches with
/// `include_str!`, `include_bytes!`, `include!` or `#[path]`, and a value it takes from the
/// build's environment with `env!` or `option_env!`, would be compiled in without being
/// hashed, so [`read_crate`] refuses a hashed file that names one on a line
/// ([`check_no_include`]), and a manifest that puts the library, the build script or a target
/// outside those files ([`parse_manifest`]).
///
/// In [`MODULE_CRATE`] nothing under `src/` is ignored: [`read_crate`], and the script, refuse a
/// file there that this does not accept.
pub fn is_hashed_source(name: &str) -> bool {
    name.ends_with(".rs") && !name.starts_with('.')
}

/// The macros that compile something the pin does not hash into the program, which
/// [`read_crate`] refuses in a hashed file by name, however they are delimited, and in a `use`,
/// which could rename them: those that read a file and those that read the build's
/// environment. The attribute that names a module's file, `path = "..."`, is refused with them.
const UNHASHED_MACROS: [&str; 5] = ["include_str", "include_bytes", "include", "option_env", "env"];

/// Reads the hashed files and the manifest of the crate in `dir`: `Cargo.toml`, `build.rs`, and
/// each file under `src/` that [`is_hashed_source`] accepts.
///
/// # Errors
/// If `Cargo.toml`, `build.rs` or `src/` cannot be read, a path is not UTF-8, `build.rs` or a
/// file under `src/` names something that would be compiled in from outside the pin
/// ([`check_no_include`]), or the manifest is not one [`parse_manifest`] reads. For
/// [`MODULE_CRATE`], also if anything under `src/` is neither a directory nor a file that
/// [`is_hashed_source`] accepts: in the module's own crate a file the pin would skip is refused
/// instead.
pub fn read_crate(dir: &Path) -> Result<(Manifest, Vec<SourceFile>), String> {
    let mut files = Vec::new();
    for name in ["Cargo.toml", "build.rs"] {
        let bytes =
            fs::read(dir.join(name)).map_err(|e| format!("{}: {name}: {e}", dir.display()))?;
        files.push(SourceFile { path: name.to_string(), bytes });
    }
    let manifest = parse_manifest(&String::from_utf8_lossy(&files[0].bytes))
        .map_err(|e| format!("{}: Cargo.toml: {e}", dir.display()))?;
    let all_hashed = manifest.name == MODULE_CRATE;
    read_tree(&dir.join("src"), "src", all_hashed, &mut files)?;
    check_no_include(&manifest.name, &files).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok((manifest, files))
}

/// Checks that neither `build.rs` nor a file of `files` under `src/`, the hashed sources of the
/// crate `package`, names outside test-only code what would compile in a file or a value the
/// pin does not hash:
///
/// * `include_str`, `include_bytes`, `include`, `env` or `option_env` followed by `!`, with any
///   delimiter and any space between;
/// * a `use` that names one of the five, which could rename it;
/// * `path =` and a string, raw or not, in an attribute or anywhere else on a line.
///
/// It is a guard against a boundary crate reading an unhashed file by accident. It reads
/// lines as rustfmt writes them, not Rust, so a macro call split over lines or made by another
/// macro is not seen; a source written to get past it is a change to a hashed file, and so to
/// the module HMAC, which is the pin. `dev_scripts/fips_module_hmac.py` makes the same check.
///
/// What is let through:
///
/// * [`UNHASHED_MODULE_INCLUDE`] in [`UNHASHED_MODULE_INCLUDE_SOURCE`] of
///   [`UNHASHED_MODULE_FILE_CRATE`], and [`GENERATED_TABLE_INCLUDE`] in
///   [`GENERATED_TABLE_SOURCE`] of [`MODULE_CRATE`];
/// * an `env!` of a variable Cargo sets ([`CARGO_ENV`]);
/// * anything in a test-only region, which is no part of the module as built: the body of a
///   module whose `#[cfg(test)]` line is directly followed by its `mod name {` line, up to the
///   `}` at that indentation, and a `#[path` line directly after a `#[cfg(test)]` line. A
///   line that begins inside a block comment or a string literal neither opens nor closes
///   such a region;
/// * a line that is a `//` comment, a doc comment and its examples included.
///
/// # Errors
/// Each file and line that does, one per line.
pub fn check_no_include(package: &str, files: &[SourceFile]) -> Result<(), String> {
    const CFG_TEST: &str = "#[cfg(test)]";
    let mut errors = Vec::new();
    for file in files.iter().filter(|f| f.path.starts_with("src/") || f.path == "build.rs") {
        let module = package == MODULE_CRATE;
        let excepted = match file.path.as_str() {
            UNHASHED_MODULE_INCLUDE_SOURCE if package == UNHASHED_MODULE_FILE_CRATE => {
                Some(UNHASHED_MODULE_INCLUDE)
            }
            GENERATED_TABLE_SOURCE if module => Some(GENERATED_TABLE_INCLUDE),
            _ => None,
        };
        // The indentation of the `#[cfg(test)]` on the line before, and of the test-only module
        // the line is in.
        let mut after_cfg_test: Option<&str> = None;
        let mut test_module: Option<&str> = None;
        // Whether the line begins inside a block comment or a string, and inside a `use`.
        let mut lex = Lex::Code;
        let mut in_use = false;
        for (n, line) in String::from_utf8_lossy(&file.bytes).lines().enumerate() {
            let in_code = lex == Lex::Code;
            lex = lex_line(lex, line);
            let text = line.trim_start_matches(is_rust_space);
            let indent = &line[..line.len() - text.len()];
            let cfg_test = after_cfg_test.take().filter(|i| *i == indent);
            if let Some(module_indent) = test_module {
                if in_code && indent == module_indent && rust_trim_end(text) == "}" {
                    test_module = None;
                }
                continue;
            }
            if in_code && rust_trim_end(text) == CFG_TEST {
                after_cfg_test = Some(indent);
                continue;
            }
            if in_code && text.starts_with("//") {
                continue;
            }
            if cfg_test.is_some() {
                if is_module_opening(text) {
                    test_module = Some(indent);
                    continue;
                }
                if text.starts_with("#[path") {
                    continue;
                }
            }
            let mut line = line.replace(CARGO_ENV, "");
            if let Some(excepted) = excepted {
                line = line.replace(excepted, "");
            }
            in_use = in_use || is_use_opening(text);
            let found = unhashed_input(&line, in_use);
            in_use = in_use && !line.contains(';');
            if let Some(m) = found {
                errors.push(format!(
                    "{}:{}: `{m}` compiles in a file or a value the source pin does not hash; \
                     only build.rs and `.rs` files under src/ are hashed, and only test-only \
                     code may name another (see check_no_include in crypto/fips-build)",
                    file.path,
                    n + 1
                ));
            }
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
}

/// What `line` names that [`check_no_include`] refuses, as its error words it: `name!` for a
/// macro of [`UNHASHED_MACROS`], `use name` for one named in a `use` (`in_use`: the line is
/// part of one), or `path =`.
fn unhashed_input(line: &str, in_use: bool) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    let is_ident = |c: &char| is_ascii_ident(*c);
    // The index after each whole identifier `word` of the line, and after any space and block
    // comments behind it.
    let after = |word: &str| {
        let word: Vec<char> = word.chars().collect();
        let chars = &chars;
        (0..chars.len()).filter_map(move |i| {
            let end = i + word.len();
            let whole = chars[i..].starts_with(&word)
                && (i == 0 || !is_ident(&chars[i - 1]))
                && !chars.get(end).is_some_and(is_ident);
            whole.then(|| skip_trivia(chars, end))
        })
    };
    for name in UNHASHED_MACROS {
        // `name != x` is a comparison: no macro is invoked with `=` for its delimiter.
        if after(name).any(|i| chars.get(i) == Some(&'!') && chars.get(i + 1) != Some(&'=')) {
            return Some(format!("{name}!"));
        }
    }
    // `= "`, or a raw string: `= r"`, `= r#"`.
    let assigns_string = |i: usize| {
        let mut value = chars.get(skip_trivia(&chars, i + 1)..).unwrap_or(&[]).iter();
        chars.get(i) == Some(&'=')
            && match value.next() {
                Some('r') => value.find(|c| **c != '#') == Some(&'"'),
                first => first == Some(&'"'),
            }
    };
    if after("path").any(assigns_string) {
        return Some("path =".to_string());
    }
    if in_use {
        for name in UNHASHED_MACROS {
            if after(name).next().is_some() {
                return Some(format!("use {name}"));
            }
        }
    }
    None
}

/// Whether `c` is part of an ASCII identifier. A letter outside ASCII is not, so a name of
/// [`UNHASHED_MACROS`] with one beside it is still that name to [`unhashed_input`], which
/// refuses it; the script reads the same way.
fn is_ascii_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether `c` is white space to rustc (The Rust Reference, "Whitespace"), which is not every
/// character with the `White_Space` property: the two direction marks are, and have not.
fn is_rust_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{b}'
            | '\u{c}'
            | '\r'
            | ' '
            | '\u{85}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// `text` without white space at its end, as rustc knows it ([`is_rust_space`]).
fn rust_trim_end(text: &str) -> &str {
    text.trim_end_matches(is_rust_space)
}

/// The index after the white space and the whole block comments of `chars` at `i`. A comment
/// that does not end on the line is not passed.
fn skip_trivia(chars: &[char], mut i: usize) -> usize {
    loop {
        while chars.get(i).is_some_and(|c| is_rust_space(*c)) {
            i += 1;
        }
        if chars.get(i..i + 2) != Some(&['/', '*']) {
            return i;
        }
        let (mut depth, mut at) = (1, i + 2);
        while depth > 0 {
            match chars.get(at..at + 2) {
                Some(['/', '*']) => (depth, at) = (depth + 1, at + 2),
                Some(['*', '/']) => (depth, at) = (depth - 1, at + 2),
                _ if at < chars.len() => at += 1,
                _ => return i,
            }
        }
        i = at;
    }
}

/// `text` without the white space and block comments it begins with; nothing, if a comment
/// does not end on the line.
fn after_leading_block_comments(text: &str) -> &str {
    let mut text = text.trim_start_matches(is_rust_space);
    while let Some(rest) = text.strip_prefix("/*") {
        let (mut depth, mut at) = (1, 0);
        while depth > 0 {
            let Some(next) = rest[at..].find(['/', '*']) else { return "" };
            at += next;
            if rest[at..].starts_with("/*") {
                depth += 1;
                at += 2;
            } else if rest[at..].starts_with("*/") {
                depth -= 1;
                at += 2;
            } else {
                at += 1;
            }
        }
        text = rest[at..].trim_start_matches(is_rust_space);
    }
    text
}

/// `text` after the keyword `word` it begins with, if it begins with it.
fn after_keyword<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    text.strip_prefix(word).filter(|rest| !rest.chars().next().is_some_and(is_ascii_ident))
}

/// Whether `text`, a line, begins a `use` declaration, with or without a visibility, whatever
/// white space and block comments are before and between its words.
fn is_use_opening(text: &str) -> bool {
    let mut text = after_leading_block_comments(text);
    if let Some(rest) = after_keyword(text, "pub") {
        text = after_leading_block_comments(rest);
        if let Some(mut inside) = text.strip_prefix('(') {
            // To the `)` that is not in a comment.
            loop {
                inside = after_leading_block_comments(inside);
                let mut rest = inside.chars();
                match rest.next() {
                    None => return false,
                    Some(')') => break,
                    Some(_) => inside = rest.as_str(),
                }
            }
            text = after_leading_block_comments(&inside[1..]);
        }
    }
    after_keyword(text, "use").is_some()
}

/// Where a line of Rust begins or ends: in code, in a block comment (nested to a depth), in a
/// string literal, or in a raw string literal (closed by `"` and that many `#`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lex {
    Code,
    Block(u32),
    Str,
    Raw(usize),
}

/// Where the line after `line` begins, if `line` begins in `state`. It knows comments, string
/// and raw string literals, and character literals from lifetimes; that is all
/// [`check_no_include`] needs to tell a line of code from one inside a comment or a string.
fn lex_line(mut state: Lex, line: &str) -> Lex {
    let c: Vec<char> = line.chars().collect();
    let is_ident = is_ascii_ident;
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        match state {
            Lex::Block(depth) => {
                if c[i] == '/' && next == Some('*') {
                    state = Lex::Block(depth + 1);
                    i += 2;
                } else if c[i] == '*' && next == Some('/') {
                    state = if depth == 1 { Lex::Code } else { Lex::Block(depth - 1) };
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Lex::Str => {
                if c[i] == '\\' {
                    i += 2;
                } else {
                    if c[i] == '"' {
                        state = Lex::Code;
                    }
                    i += 1;
                }
            }
            Lex::Raw(hashes) => {
                let end = i + 1 + hashes;
                if c[i] == '"' && end <= c.len() && c[i + 1..end].iter().all(|h| *h == '#') {
                    state = Lex::Code;
                    i = end;
                } else {
                    i += 1;
                }
            }
            Lex::Code => match c[i] {
                '/' if next == Some('/') => return state,
                '/' if next == Some('*') => {
                    state = Lex::Block(1);
                    i += 2;
                }
                '"' => {
                    state = Lex::Str;
                    i += 1;
                }
                // `r"`, `r#"`, and the same after `b` or `c`; not the end of an identifier.
                'r' if i == 0
                    || !is_ident(c[i - 1])
                    || (matches!(c[i - 1], 'b' | 'c') && (i == 1 || !is_ident(c[i - 2]))) =>
                {
                    let hashes = c[i + 1..].iter().take_while(|h| **h == '#').count();
                    if c.get(i + 1 + hashes) == Some(&'"') {
                        state = Lex::Raw(hashes);
                        i += hashes + 2;
                    } else {
                        i += 1;
                    }
                }
                // A character literal, escaped or not; anything else is a lifetime.
                '\'' if next == Some('\\') => {
                    i += 3;
                    while i < c.len() && c[i] != '\'' {
                        i += 1;
                    }
                    i += 1;
                }
                '\'' if c.get(i + 2) == Some(&'\'') => i += 3,
                _ => i += 1,
            },
        }
    }
    state
}

/// Whether `text`, a line without its indentation, opens an inline module: `mod name {`, with
/// or without a visibility.
fn is_module_opening(text: &str) -> bool {
    let text = rust_trim_end(text);
    let declaration = match text.find(" mod ") {
        Some(at) if text.starts_with("pub") => &text[at + 1..],
        _ => text,
    };
    declaration.starts_with("mod ") && text.ends_with('{')
}

/// Appends every hashed file under `dir` ([`is_hashed_source`]), recursively, with its path
/// prefixed by `rel`. With `all_hashed`, anything else there but a directory is an error rather
/// than skipped.
fn read_tree(
    dir: &Path,
    rel: &str,
    all_hashed: bool,
    files: &mut Vec<SourceFile>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = entry.file_name();
        let name =
            name.to_str().ok_or_else(|| format!("{}: a file name is not UTF-8", dir.display()))?;
        let path = entry.path();
        let hashed = is_hashed_source(name);
        let child = format!("{rel}/{name}");
        // `metadata` follows a symlink, so a linked file is hashed as its target's contents. An
        // ignored name may be a dangling symlink (Emacs's `.#x.rs` lock), which is skipped.
        let meta = match fs::metadata(&path) {
            Ok(meta) => meta,
            Err(_) if !hashed && all_hashed => return Err(unhashed_file(dir, &child)),
            Err(_) if !hashed => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        if meta.is_dir() {
            read_tree(&path, &child, all_hashed, files)?;
        } else if hashed && meta.is_file() {
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            files.push(SourceFile { path: child, bytes });
        } else if all_hashed {
            return Err(unhashed_file(dir, &child));
        }
    }
    Ok(())
}

/// The error for `child`, found in `dir`, which the source pin would skip under the `src/` of
/// [`MODULE_CRATE`].
fn unhashed_file(dir: &Path, child: &str) -> String {
    format!(
        "{}: {child} is not hashed by the source pin, which hashes the `.rs` files whose name \
         does not start with `.`; under the src/ of {MODULE_CRATE}, the module's own crate, \
         such a file is refused, not skipped. Remove it. The one unhashed file of the module \
         is {UNHASHED_MODULE_FILE}, beside the Cargo.toml of {UNHASHED_MODULE_FILE_CRATE}",
        dir.display()
    )
}

/// The per-crate source HMAC: HMAC-SHA-512 under the module key over the files in bytewise order
/// of their relative paths, each encoded as the path, a zero byte, the length of its canonical
/// bytes as 8 big-endian bytes, then those bytes. The canonical form turns every CRLF into LF, so
/// that a Windows checkout (`.gitattributes` has `* text=auto`) hashes as a Unix one does. The
/// order of `files` does not matter.
pub fn crate_hmac(files: &[SourceFile]) -> [u8; HMAC_LEN] {
    let mut sorted: Vec<&SourceFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let key = hmac_key();
    let mut mac = key.create_generator();
    for file in sorted {
        let canonical = crlf_to_lf(&file.bytes);
        mac.do_update(file.path.as_bytes());
        mac.do_update(&[0]);
        mac.do_update(&(canonical.len() as u64).to_be_bytes());
        mac.do_update(&canonical);
    }
    mac.do_final()
}

/// `bytes` with every CR LF pair replaced by LF. A CR not followed by LF stays.
pub fn crlf_to_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 1;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// The `links` value Cargo expects of a boundary package: its name with `-` as `_`.
fn links_of(package: &str) -> String {
    package.replace('-', "_")
}

/// The `<LINKS>` part of the `DEP_<LINKS>_SRC_DIR` variable Cargo sets for a `links` value.
pub fn dep_var_links(links: &str) -> String {
    links.to_ascii_uppercase().replace('-', "_")
}

/// Checks that the crates found are exactly [`BOUNDARY`], each but [`MODULE_CRATE`] named by the
/// `DEP_<LINKS>_SRC_DIR` of its `links` key and [`MODULE_CRATE`] by none, and that the boundary
/// is closed: every normal dependency of a boundary crate is in [`BOUNDARY`] or
/// [`EXTERNAL_PINS`].
///
/// # Errors
/// Every disagreement found, one per line.
pub fn check_closure(crates: &[BoundaryCrate]) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for c in crates {
        let name = c.manifest.name.as_str();
        if seen.contains(&name) {
            errors.push(format!("`{name}` was found twice"));
        }
        seen.push(name);
        match c.dep_links.as_deref() {
            None if name != MODULE_CRATE => errors.push(format!(
                "`{name}` was not named by a DEP_<LINKS>_SRC_DIR variable; only {MODULE_CRATE} \
                 is read from the build script's own directory"
            )),
            None => {}
            Some(dep_links) => {
                if name == MODULE_CRATE {
                    errors.push(format!(
                        "`{name}` was named by DEP_{dep_links}_SRC_DIR, but the module's own \
                         crate is read from the build script's own directory"
                    ));
                } else if !BOUNDARY.contains(&name) {
                    errors.push(format!(
                        "`{name}` (DEP_{dep_links}_SRC_DIR) is not in the module boundary list, \
                         BOUNDARY in crypto/fips-build/src/lib.rs"
                    ));
                }
                let links = links_of(name);
                if c.manifest.links.as_deref() != Some(links.as_str()) {
                    errors.push(format!(
                        "`{name}` must have `links = \"{links}\"` in its Cargo.toml"
                    ));
                }
                if dep_links != dep_var_links(&links) {
                    errors.push(format!("`{name}` was named by DEP_{dep_links}_SRC_DIR"));
                }
            }
        }
        for dep in &c.manifest.normal_deps {
            let external = EXTERNAL_PINS.iter().any(|p| p.name == dep);
            if !BOUNDARY.contains(&dep.as_str()) && !external {
                errors.push(format!(
                    "`{name}` depends on `{dep}`, which is not in the module boundary: add it \
                     to BOUNDARY in crypto/fips-build/src/lib.rs and to the dependencies \
                     of bouncycastle-fips, or, for a crate from crates.io, to EXTERNAL_PINS and \
                     the `=` requirements of bouncycastle-fips (crypto/fips/EXTERNAL_CRATES.md); \
                     or drop the dependency"
                ));
            }
        }
    }
    for name in BOUNDARY {
        if seen.contains(&name) {
            continue;
        }
        if name == MODULE_CRATE {
            errors.push(format!(
                "`{name}`, the module's own crate, has no row: its build script must read its own \
                 directory"
            ));
        } else {
            errors.push(format!(
                "`{name}` is in the module boundary but no DEP_{}_SRC_DIR reached the build \
                 script: it must be a direct dependency of bouncycastle-fips and have `links = \
                 \"{}\"` and a build script that emits `cargo:src_dir`",
                dep_var_links(&links_of(name)),
                links_of(name)
            ));
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
}

/// The table: one row per boundary crate, its package name and [`crate_hmac`], and one
/// per crate of [`EXTERNAL_PINS`], its package name and [`external_hmac`]; ordered bytewise by
/// package name. The order of `crates` does not matter.
///
/// # Errors
/// As [`check_closure`].
pub fn build_table(crates: &[BoundaryCrate]) -> Result<Vec<TableRow>, String> {
    check_closure(crates)?;
    let mut table: Vec<TableRow> =
        crates.iter().map(|c| (c.manifest.name.clone(), crate_hmac(&c.files))).collect();
    table.extend(external_rows());
    table.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(table)
}

/// The validated-build gate: `expected` is the published value in a build with
/// `--cfg bouncycastle_fips_validated`, and `None` otherwise, in which case nothing is compared.
///
/// `file` is where the published value was read from, for the error.
///
/// # Errors
/// If `expected` is given and differs from `module`, with both values, the first of which is
/// what `file` must hold should the sources be the ones meant.
pub fn check_expected(
    module: &[u8; HMAC_LEN],
    expected: Option<&[u8; HMAC_LEN]>,
    file: &Path,
) -> Result<(), String> {
    match expected {
        Some(expected) if expected != module => Err(format!(
            "the module HMAC of these sources is\n  {}\nbut `--cfg bouncycastle_fips_validated` \
             expects the published value\n  {}\nfrom {file}. The boundary crates are not the \
             validated sources. If they are the ones meant, write the first value above over \
             that file, as its one line of 128 hex digits",
            hex(module),
            hex(expected),
            file = file.display(),
        )),
        _ => Ok(()),
    }
}

/// The module HMAC in the text of [`UNHASHED_MODULE_FILE`]: 128 lowercase hex digits, followed by
/// nothing, a line feed, or a carriage return and a line feed (a Windows checkout's line end).
/// [`UNHASHED_MODULE_INCLUDE_SOURCE`] of [`UNHASHED_MODULE_FILE_CRATE`] decodes the same form at
/// compile time.
///
/// # Errors
/// If `text` is anything else.
pub fn parse_expected(text: &str) -> Result<[u8; HMAC_LEN], String> {
    let digits = text.strip_suffix('\n').map_or(text, |t| t.strip_suffix('\r').unwrap_or(t));
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let nibbles: Option<Vec<u8>> = digits.bytes().map(digit).collect();
    match nibbles {
        Some(n) if n.len() == 2 * HMAC_LEN => {
            let mut out = [0u8; HMAC_LEN];
            for (byte, pair) in out.iter_mut().zip(n.chunks(2)) {
                *byte = (pair[0] << 4) | pair[1];
            }
            Ok(out)
        }
        _ => Err(format!(
            "{UNHASHED_MODULE_FILE} must hold the module HMAC as {} lowercase hex digits and a \
             line end, and nothing else",
            2 * HMAC_LEN
        )),
    }
}

/// The Rust source of the generated file: the table, the toolchain record, the module HMAC in a
/// comment, and [`EXTERNAL_PINS`] as `EXTERNAL`. The module HMAC is not a constant the code reads, since it is derived from the
/// table, never stored on its own.
pub fn render(table: &[TableRow], toolchain: &Toolchain) -> String {
    let mut s = String::new();
    s.push_str("// @generated by the build script of bouncycastle-fips. Do not edit.\n");
    let _ = writeln!(s, "// Module HMAC, derived from TABLE: {}", hex(&module_hmac(table)));
    let _ = writeln!(s, "pub(crate) const TABLE: [ModuleTableEntry; {}] = [", table.len());
    for (name, hmac) in table {
        let _ = writeln!(s, "    ModuleTableEntry {{\n        package: {name:?},\n        hmac: [");
        s.push_str(&rust_bytes(hmac, "            "));
        s.push_str("        ],\n    },\n");
    }
    s.push_str("];\n");
    let _ = writeln!(
        s,
        "pub(crate) const TOOLCHAIN: ToolchainRecord = ToolchainRecord {{\n    rustc: {:?},\n    \
         host: {:?},\n    target: {:?},\n    opt_level: {:?},\n    profile: {:?},\n    \
         features: &{:?},\n    fips_integrity: {:?},\n    fips_validated: {:?},\n    \
         fips_corrupt_kat: &{:?},\n    target_features: &{:?},\n    rustflags: &{:?},\n    crate_features: &[",
        toolchain.rustc,
        toolchain.host,
        toolchain.target,
        toolchain.opt_level,
        toolchain.profile,
        toolchain.features,
        toolchain.fips_integrity,
        toolchain.fips_validated,
        toolchain.fips_corrupt_kat,
        toolchain.target_features,
        toolchain.rustflags
    );
    for (package, features) in &toolchain.crate_features {
        let _ = writeln!(
            s,
            "        CrateFeatures {{ package: {package:?}, features: &{features:?} }},"
        );
    }
    s.push_str("    ],\n};\n");
    let _ = writeln!(s, "pub(crate) const EXTERNAL: [ExternalCrate; {}] = [", EXTERNAL_PINS.len());
    for pin in EXTERNAL_PINS {
        let checksum = parse_checksum(pin.checksum).expect("EXTERNAL_PINS checksums are valid");
        let _ = writeln!(
            s,
            "    ExternalCrate {{\n        package: {:?},\n        version: {:?},\n        \
             checksum: [",
            pin.name, pin.version
        );
        s.push_str(&rust_bytes(&checksum, "            "));
        s.push_str("        ],\n    },\n");
    }
    s.push_str("];\n");
    s
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `bytes` as `0x..,` literals, 8 to a line, each line starting with `indent`.
fn rust_bytes(bytes: &[u8], indent: &str) -> String {
    let mut s = String::new();
    for line in bytes.chunks(8) {
        s.push_str(indent);
        let items: Vec<String> = line.iter().map(|b| format!("0x{b:02x},")).collect();
        s.push_str(&items.join(" "));
        s.push('\n');
    }
    s
}

/// Reads `[package] name` and `links`, and the names and version requirements of the normal
/// dependencies, from a `Cargo.toml`: `[dependencies]` and `[target.<cfg>.dependencies]` tables, with `name = ...` or
/// `name.key = ...` entries, and `[dependencies.<name>]` tables, the form `cargo package` writes.
/// This is not a TOML parser: it reads the subset Cargo manifests use, and refuses what it cannot
/// read rather than miss a dependency.
///
/// It also holds the manifest to the files the source pin hashes (`check_target_path`).
///
/// # Errors
/// No `[package] name`; a multi-line string; a `\` in a key or a table header, or a quote in a
/// `[[...]]` header; a renamed dependency (`package = ...`), since the
/// closure is checked by package name; a build script, library or target outside the hashed
/// files or the crate directory; a dependency table reached by a dotted key or given as
/// an inline table from outside it (`dependencies.x = "1"` or `dependencies = { x = "1" }` at
/// the top, or `dependencies.x = "1"` under `[target.<cfg>]`), which Cargo accepts.
pub fn parse_manifest(text: &str) -> Result<Manifest, String> {
    // A key with an escape in it (`"p\u0061th"`) is another spelling of a key that is read.
    const ESCAPED_KEY: &str = "a `\\` in a key or a table header is not supported";
    const QUOTED_ARRAY_HEADER: &str = "a quoted name in a `[[...]]` header is not supported";
    #[derive(PartialEq)]
    enum Table {
        Package,
        DepList,
        OneDep,
        Other,
    }
    let mut table = Table::Other;
    // The segments of the current table header; empty for the top-level table.
    let mut header: Vec<String> = Vec::new();
    let mut name = None;
    let mut links = None;
    let mut deps = Vec::new();
    let mut requirements = Vec::new();
    // Open brackets and braces of a value that continues on the next lines (a multi-line array).
    let mut depth: i32 = 0;
    for (n, raw) in text.lines().enumerate() {
        let n = n + 1;
        if raw.contains("\"\"\"") || raw.contains("'''") {
            return Err(format!("line {n}: multi-line strings are not supported"));
        }
        let line = strip_comment(raw).trim();
        if depth > 0 {
            depth += bracket_balance(line);
            if table != Table::Other && has_key(line, "package") {
                return Err(format!("line {n}: renamed dependencies are not supported"));
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if let Some(target) = line.strip_prefix("[[") {
            // A quoted name is the same table to Cargo and would not be read as one here.
            if target.contains(['"', '\'', '\\']) {
                return Err(format!("line {n}: {QUOTED_ARRAY_HEADER}"));
            }
            table = Table::Other;
            // Not a table of the top level, and not `lib`: `[[lib]]` is nothing to Cargo.
            header = vec![format!("[[{}", target.trim_end_matches(']').trim())];
            continue;
        }
        if let Some(text) = line.strip_prefix('[') {
            let text = text
                .strip_suffix(']')
                .ok_or_else(|| format!("line {n}: unterminated table header"))?;
            if text.contains('\\') {
                return Err(format!("line {n}: {ESCAPED_KEY}"));
            }
            header = key_segments(text);
            let seg: Vec<&str> = header.iter().map(String::as_str).collect();
            table = match seg.as_slice() {
                ["package"] => Table::Package,
                ["dependencies"] | ["target", _, "dependencies"] => Table::DepList,
                ["dependencies", dep] | ["target", _, "dependencies", dep] => {
                    deps.push(dep.to_string());
                    Table::OneDep
                }
                _ => Table::Other,
            };
            continue;
        }
        let Some(eq) = find_outside_quotes(line, '=') else {
            continue;
        };
        if line[..eq].contains('\\') {
            return Err(format!("line {n}: {ESCAPED_KEY}"));
        }
        let key = key_segments(&line[..eq]);
        let value = line[eq + 1..].trim();
        depth = bracket_balance(value);
        if matches!(table, Table::Package | Table::Other) {
            let full: Vec<&str> = header.iter().chain(&key).map(String::as_str).collect();
            check_target_path(&full, value).map_err(|e| format!("line {n}: {e}"))?;
            if is_dependency_path(&full) {
                return Err(format!(
                    "line {n}: dependencies given by a dotted key or an inline table from outside \
                     their [dependencies] or [target.<cfg>.dependencies] table are not supported"
                ));
            }
        }
        match table {
            Table::Package if key == ["name"] => name = Some(unquote(value)),
            Table::Package if key == ["links"] => links = Some(unquote(value)),
            Table::DepList => {
                if key.get(1).map(String::as_str) == Some("package") || has_key(value, "package") {
                    return Err(format!("line {n}: renamed dependencies are not supported"));
                }
                if let Some(dep) = key.first() {
                    deps.push(dep.clone());
                    // `dep = "req"`, `dep = { version = "req", .. }` or `dep.version = "req"`.
                    let req = match key.get(1).map(String::as_str) {
                        None if value.starts_with(['"', '\'']) => Some(unquote(value)),
                        None => inline_value(value, "version"),
                        Some("version") => Some(unquote(value)),
                        Some(_) => None,
                    };
                    if let Some(req) = req {
                        requirements.push((dep.clone(), req));
                    }
                }
            }
            Table::OneDep if key == ["package"] => {
                return Err(format!("line {n}: renamed dependencies are not supported"));
            }
            Table::OneDep if key == ["version"] => {
                // The table's dependency is the one its header pushed last.
                if let Some(dep) = deps.last() {
                    requirements.push((dep.clone(), unquote(value)));
                }
            }
            _ => {}
        }
    }
    let name = name.ok_or_else(|| "no [package] name".to_string())?;
    Ok(Manifest { name, links, normal_deps: deps, requirements })
}

/// The targets of a manifest that take a `path`, beside `[lib]`.
const TARGET_TABLES: [&str; 4] = ["bin", "example", "test", "bench"];

/// Checks one key of a manifest, `full` (table header and key, an array of tables' header as
/// `[[name`) with its `value`, against what the source pin hashes: `src/`, `build.rs` and the
/// manifest itself.
///
/// # Errors
/// `[package] build` other than `"build.rs"`; `[lib] path` other than `"src/lib.rs"`; the
/// `path` of a `[[bin]]`, `[[example]]`, `[[test]]` or `[[bench]]` that is absolute or has a
/// `..` in it, so may lie outside the crate directory; and `lib` or one of those four given as
/// an inline table or array, which is not read.
fn check_target_path(full: &[&str], value: &str) -> Result<(), String> {
    let value = unquote(value);
    match full {
        ["package", "build"] if value != "build.rs" => Err(format!(
            "`build = {value}`: the build script the source pin hashes is build.rs, the default"
        )),
        ["lib", "path"] if value != "src/lib.rs" => Err(format!(
            "`[lib] path = {value}`: the sources the source pin hashes are those under src/, \
             from src/lib.rs, the default"
        )),
        [target, "path"]
            if target.strip_prefix("[[").is_some_and(|t| TARGET_TABLES.contains(&t))
                && (value.starts_with(['/', '\\'])
                    || value.contains(':')
                    || value.split(['/', '\\']).any(|part| part == "..")) =>
        {
            Err(format!("`{target}]] path = {value}` may lie outside the crate directory"))
        }
        [table] | [table, _]
            if full.len() == 1 && (*table == "lib" || TARGET_TABLES.contains(table))
                || full.len() == 2 && TARGET_TABLES.contains(table) =>
        {
            Err(format!(
                "`{table}` given as an inline table, an inline array or by a dotted key is not \
                 supported: write it as a table, so that its `path` is read"
            ))
        }
        _ => Ok(()),
    }
}

/// Whether the full key `path` (table header and key) is, or is inside, a table of normal
/// dependencies: `dependencies...` or `target.<cfg>.dependencies...`.
fn is_dependency_path(path: &[&str]) -> bool {
    matches!(path, ["dependencies", ..] | ["target", _, "dependencies", ..])
}

/// The value of `key` in the inline table `value` (`{ version = "1", features = [..] }`),
/// unquoted, if it has one.
fn inline_value(value: &str, key: &str) -> Option<String> {
    let mut rest = value.trim().strip_prefix('{')?.trim_end().strip_suffix('}')?;
    loop {
        let (part, tail) = match find_outside_quotes(rest, ',') {
            Some(i) => (&rest[..i], Some(&rest[i + 1..])),
            None => (rest, None),
        };
        if let Some(eq) = find_outside_quotes(part, '=')
            && key_segments(&part[..eq]) == [key]
        {
            return Some(unquote(&part[eq + 1..]));
        }
        rest = tail?;
    }
}

/// `line` up to the first `#` outside a string.
fn strip_comment(line: &str) -> &str {
    match find_outside_quotes(line, '#') {
        Some(i) => &line[..i],
        None => line,
    }
}

/// The byte index of the first `wanted` outside a `"..."` or `'...'` string.
fn find_outside_quotes(s: &str, wanted: char) -> Option<usize> {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == wanted => return Some(i),
            None if c == '"' || c == '\'' => quote = Some(c),
            None => {}
        }
    }
    None
}

/// `s` with its strings removed, so that their contents are not read as syntax.
fn without_strings(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find(['"', '\'']) {
        out.push_str(&rest[..i]);
        let quote = rest[i..].chars().next().unwrap_or('"');
        let tail = &rest[i + 1..];
        // The closing quote: the first unescaped one, for a basic string.
        let mut end = None;
        let mut escaped = false;
        for (j, c) in tail.char_indices() {
            if quote == '"' && escaped {
                escaped = false;
            } else if quote == '"' && c == '\\' {
                escaped = true;
            } else if c == quote {
                end = Some(j);
                break;
            }
        }
        match end {
            Some(j) => rest = &tail[j + 1..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Open minus closed brackets and braces outside strings.
fn bracket_balance(s: &str) -> i32 {
    without_strings(s)
        .chars()
        .map(|c| match c {
            '[' | '{' => 1,
            ']' | '}' => -1,
            _ => 0,
        })
        .sum()
}

/// Whether `value` contains `key = ` as a key of an inline table, outside strings.
fn has_key(value: &str, key: &str) -> bool {
    without_strings(value)
        .split(['{', ',', '}'])
        .any(|part| part.split('=').next().map(str::trim) == Some(key) && part.contains('='))
}

/// The segments of a TOML dotted key, unquoted and trimmed: `target.'cfg(unix)'.dependencies`
/// is `target`, `cfg(unix)`, `dependencies`.
fn key_segments(key: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut rest = key.trim();
    loop {
        match find_outside_quotes(rest, '.') {
            Some(i) => {
                segments.push(unquote(rest[..i].trim()));
                rest = rest[i + 1..].trim();
            }
            None => {
                segments.push(unquote(rest.trim()));
                return segments;
            }
        }
    }
}

/// `s` without one pair of surrounding `"` or `'`, if it has them.
fn unquote(s: &str) -> String {
    let s = s.trim();
    for q in ['"', '\''] {
        if let Some(inner) = s.strip_prefix(q).and_then(|t| t.strip_suffix(q)) {
            return inner.to_string();
        }
    }
    s.to_string()
}
