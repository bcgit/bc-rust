//! The module's source pin, as the build embedded it: the table of per-crate source HMACs and
//! pinned external crates, the toolchain record, and the module HMAC recomputed from the table.
//!
//! The build script (`build.rs`, with `bouncycastle-fips-build`) writes the table and the record;
//! [`module_hmac`] recomputes the module HMAC here with its own copy of the encoding, so a table
//! changed after the build gives a different value. With `--cfg bouncycastle_fips_validated`, the
//! power-on self-tests compare that value with the published constant.

use bouncycastle_core::errors::MACError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestedAlgorithm};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::MACGenerator;
use bouncycastle_digest::hmac::HMACKey;
use bouncycastle_digest::sha2::SHA512;

/// The length of a per-crate source HMAC and of the module HMAC: HMAC-SHA-512's output.
pub const MODULE_HMAC_LEN: usize = 64;

/// The HMAC key of every per-crate source HMAC and of the module HMAC, the software integrity
/// test's too. It is public: the values are a fingerprint of the sources that anyone can
/// recompute.
pub const MODULE_HMAC_KEY: &[u8; 41] = bouncycastle_fips_image::KEY;

/// One entry of the module table: a crate inside the module boundary and the HMAC-SHA-512 that
/// pins it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleTableEntry {
    /// The crate's full package name, e.g. `bouncycastle-symmetric` or `getrandom`.
    pub package: &'static str,
    /// HMAC-SHA-512 under [`MODULE_HMAC_KEY`]. For a crate of this project, over its `src/`,
    /// `Cargo.toml` and `build.rs` (`expected_module_hmac.hex` of `bouncycastle-fips`, the
    /// published module HMAC, is outside all three); for one of the [`external_crates`], over
    /// its name, a zero byte, its version, a zero byte and its 32 checksum bytes.
    pub hmac: [u8; MODULE_HMAC_LEN],
}

/// The length of a registry checksum: SHA-256's output.
pub const CHECKSUM_LEN: usize = 32;

/// A crate from crates.io inside the module boundary, as pinned: `bouncycastle-fips`'s
/// `Cargo.toml` asks for exactly this version, and the program's `Cargo.lock` is to show this
/// checksum (crypto/fips/EXTERNAL_CRATES.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalCrate {
    /// The package name, e.g. `getrandom`.
    pub package: &'static str,
    /// The exact version.
    pub version: &'static str,
    /// The `checksum` of the package in `Cargo.lock`: the SHA-256 of its `.crate` file.
    pub checksum: [u8; CHECKSUM_LEN],
}

/// The toolchain and settings that built this copy of the module, recorded beside the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolchainRecord {
    /// The first line of `rustc -vV`: the compiler's version, commit and date.
    pub rustc: &'static str,
    /// The compiler's host triple.
    pub host: &'static str,
    /// The target triple the module was built for.
    pub target: &'static str,
    /// The optimisation level: `0` to `3`, `s` or `z`.
    pub opt_level: &'static str,
    /// `debug` or `release`: which of the two the Cargo profile built inherits from, not its name.
    pub profile: &'static str,
    /// The enabled cargo features of `bouncycastle-fips`, sorted.
    pub features: &'static [&'static str],
    /// Whether the build had `--cfg bouncycastle_fips_integrity`: whether the software integrity
    /// test is compiled in.
    pub fips_integrity: bool,
    /// Whether the build had `--cfg bouncycastle_fips_validated`: whether the build and the
    /// power-on self-tests held the module HMAC to the published constant.
    pub fips_validated: bool,
    /// The algorithms whose known-answer test the build made fail, with
    /// `--cfg bouncycastle_fips_corrupt_kat="<algorithm>"`: empty in every build but a
    /// fault-induction one, whose module refuses that algorithm and enters the error state at
    /// its first use.
    pub fips_corrupt_kat: &'static [&'static str],
    /// The target features enabled, which `-C target-cpu` and `-C target-feature` change, sorted.
    pub target_features: &'static [&'static str],
    /// Every flag rustc was given for the target through `RUSTFLAGS`, `build.rustflags` or
    /// `target.<triple>.rustflags`, in order: a `--cfg getrandom_backend` that replaces the
    /// entropy source shows here, for one. Values inherited from the workspace's root
    /// `Cargo.toml` (edition, dependency features, profiles) do not, nor does the rest of
    /// `.cargo/config.toml`; nor are any of these covered by the module HMAC.
    pub rustflags: &'static [&'static str],
    /// The enabled cargo features of each other crate inside the module boundary, in table
    /// order.
    pub crate_features: &'static [CrateFeatures],
}

/// The enabled cargo features of one crate inside the module boundary, as Cargo unified them for
/// the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrateFeatures {
    /// The crate's full package name, e.g. `bouncycastle-ec`.
    pub package: &'static str,
    /// Its enabled cargo features, sorted.
    pub features: &'static [&'static str],
}

// TABLE, TOOLCHAIN and EXTERNAL, written by build.rs.
include!(concat!(env!("OUT_DIR"), "/module_table.rs"));

/// The module table: every crate inside the module boundary with its source HMAC, and every one
/// of the [`external_crates`] with the HMAC of its pin, ordered bytewise by package name. The same
/// in every program built from the same sources, whatever else the program links.
pub fn module_table() -> &'static [ModuleTableEntry] {
    &TABLE
}

/// The crates from crates.io inside the module boundary, with the versions and checksums that
/// their rows of [`module_table`] pin, ordered bytewise by package name.
pub fn external_crates() -> &'static [ExternalCrate] {
    &EXTERNAL
}

/// The toolchain and settings that built this copy of the module.
pub fn toolchain() -> &'static ToolchainRecord {
    &TOOLCHAIN
}

/// The module HMAC, recomputed from [`module_table`]: HMAC-SHA-512 under [`MODULE_HMAC_KEY`] over
/// the entries in table order, each as the package name, a zero byte and the 64 hash bytes. A
/// validated version of the module publishes it in its Security Policy.
///
/// # Errors
/// [`SelfTestError::NotPassed`] for HMAC if HMAC-SHA-512 cannot be used: its self-test, which
/// this runs on first use, has failed, or the module is in the error state.
///
/// # Panics
/// If SHA-512 cannot be used, as every SHA-512 hash does then.
pub fn module_hmac() -> Result<[u8; MODULE_HMAC_LEN], SelfTestError> {
    module_hmac_of(&TABLE)
}

/// What an operator compares with the Security Policy: the module table, the module HMAC, the
/// external crates and the toolchain record, from [`module_info`].
///
/// Its [`Display`](core::fmt::Display) form is what `bc-rust fips-info` prints, one item per
/// line, hex in lowercase:
///
/// ```text
/// <package name> <128 hex digits>        one line per table entry, in table order
/// module-hmac <128 hex digits>
/// external <package> <version> <64 hex digits>   one line per external crate, in table order
/// toolchain.rustc <rustc>
/// toolchain.host <host>
/// toolchain.target <target>
/// toolchain.opt-level <opt-level>
/// toolchain.profile <profile>
/// toolchain.features[ <feature>]...
/// toolchain.cfg.bouncycastle_fips_integrity on|off
/// toolchain.cfg.bouncycastle_fips_validated on|off
/// toolchain.cfg.bouncycastle_fips_corrupt_kat off|<algorithm>[,<algorithm>]...
/// toolchain.target-features[ <feature>]...
/// toolchain.rustflags[ <flag as a quoted Rust string>]...
/// ```
///
/// The lines before the toolchain record are exactly what `dev_scripts/fips_module_hmac.py`
/// prints over the same sources and the `Cargo.lock` of the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleInfo {
    /// [`module_table`].
    pub table: &'static [ModuleTableEntry],
    /// [`module_hmac`], recomputed from [`ModuleInfo::table`].
    pub module_hmac: [u8; MODULE_HMAC_LEN],
    /// [`external_crates`].
    pub external: &'static [ExternalCrate],
    /// [`toolchain`].
    pub toolchain: &'static ToolchainRecord,
}

/// The module table, the module HMAC, the external crates and the toolchain record together, to
/// print.
///
/// # Errors
/// As [`module_hmac`].
pub fn module_info() -> Result<ModuleInfo, SelfTestError> {
    Ok(ModuleInfo {
        table: module_table(),
        module_hmac: module_hmac()?,
        external: external_crates(),
        toolchain: toolchain(),
    })
}

impl core::fmt::Display for ModuleInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        /// `bytes` as lowercase hex, then the end of the line.
        fn hex_line(f: &mut core::fmt::Formatter<'_>, bytes: &[u8]) -> core::fmt::Result {
            for b in bytes {
                write!(f, "{b:02x}")?;
            }
            writeln!(f)
        }
        for entry in self.table {
            write!(f, "{} ", entry.package)?;
            hex_line(f, &entry.hmac)?;
        }
        f.write_str("module-hmac ")?;
        hex_line(f, &self.module_hmac)?;
        for e in self.external {
            write!(f, "external {} {} ", e.package, e.version)?;
            hex_line(f, &e.checksum)?;
        }
        let t = self.toolchain;
        writeln!(f, "toolchain.rustc {}", t.rustc)?;
        writeln!(f, "toolchain.host {}", t.host)?;
        writeln!(f, "toolchain.target {}", t.target)?;
        writeln!(f, "toolchain.opt-level {}", t.opt_level)?;
        writeln!(f, "toolchain.profile {}", t.profile)?;
        f.write_str("toolchain.features")?;
        for feature in t.features {
            write!(f, " {feature}")?;
        }
        writeln!(f)?;
        let on = |set: bool| if set { "on" } else { "off" };
        writeln!(f, "toolchain.cfg.bouncycastle_fips_integrity {}", on(t.fips_integrity))?;
        writeln!(f, "toolchain.cfg.bouncycastle_fips_validated {}", on(t.fips_validated))?;
        f.write_str("toolchain.cfg.bouncycastle_fips_corrupt_kat ")?;
        if t.fips_corrupt_kat.is_empty() {
            f.write_str("off")?;
        }
        for (i, algorithm) in t.fips_corrupt_kat.iter().enumerate() {
            write!(f, "{}{algorithm}", if i == 0 { "" } else { "," })?;
        }
        writeln!(f)?;
        f.write_str("toolchain.target-features")?;
        for feature in t.target_features {
            write!(f, " {feature}")?;
        }
        writeln!(f)?;
        // Quoted, since a flag may hold spaces.
        f.write_str("toolchain.rustflags")?;
        for flag in t.rustflags {
            write!(f, " {flag:?}")?;
        }
        writeln!(f)
    }
}

/// The module HMAC of `table`, in the order given.
fn module_hmac_of(table: &[ModuleTableEntry]) -> Result<[u8; MODULE_HMAC_LEN], SelfTestError> {
    // 41 bytes fit a 64-byte KeyMaterial, and a MACKey-tagged key is accepted when the strength
    // check is skipped, so only the HMAC gate can refuse; the key is a public string, so the
    // strength check is beside the point.
    let refused = |status| SelfTestError::NotPassed(SelfTestedAlgorithm::HMAC, status);
    let material = KeyMaterial::<64>::from_bytes_as_type(MODULE_HMAC_KEY, KeyType::MACKey)
        .map_err(|_| refused(SelfTestStatus::Failed))?;
    let key = HMACKey::<SHA512>::from_key_material_allow_weak(&material).map_err(|e| match e {
        MACError::SelfTestNotPassed(status) => refused(status),
        _ => refused(SelfTestStatus::Failed),
    })?;
    let mut mac = key.create_generator();
    for entry in table {
        mac.do_update(entry.package.as_bytes());
        mac.do_update(&[0]);
        mac.do_update(&entry.hmac);
    }
    Ok(mac.do_final())
}

/// The module integrity check of a validated build: the module HMAC recomputed from the embedded
/// table against the published constant. The build has already refused sources that do not
/// match, so a failure here means the table in the program is not the one built.
#[cfg(bouncycastle_fips_validated)]
pub(crate) mod validated {
    use bouncycastle_core::fips::{
        SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm,
    };

    use super::{MODULE_HMAC_LEN, ModuleTableEntry, TABLE, TOOLCHAIN, module_hmac_of};
    use crate::EXPECTED_MODULE_HMAC;

    // The build script compares the module HMAC with the published value only if it sees this
    // `cfg` itself, as `CARGO_CFG_BOUNCYCASTLE_FIPS_VALIDATED`, which it records here. Cargo
    // does not set that for a `cfg` given to this crate's compilation alone
    // (`cargo rustc -- --cfg`), and then nothing was compared.
    const _: () = assert!(
        TOOLCHAIN.fips_validated,
        "`--cfg bouncycastle_fips_validated` did not reach the build script of bouncycastle-fips, \
         which compares the module HMAC with expected_module_hmac.hex: give it in RUSTFLAGS or \
         in `build.rustflags`"
    );

    /// The module integrity check's status. Only [`self_test`] runs it.
    static STATUS: SelfTestStatusCell =
        SelfTestStatusCell::new(SelfTestedAlgorithm::ModuleIntegrity);

    /// Runs the module integrity check, over HMAC-SHA-512, which runs its self-test on first use.
    pub(crate) fn self_test() -> Result<(), SelfTestError> {
        STATUS.run(|| matches(&TABLE, &EXPECTED_MODULE_HMAC))
    }

    /// Where the module integrity check stands.
    pub(crate) fn status() -> SelfTestStatus {
        STATUS.get()
    }

    /// Whether the module HMAC of `table` is `expected`.
    fn matches(table: &[ModuleTableEntry], expected: &[u8; MODULE_HMAC_LEN]) -> bool {
        module_hmac_of(table).is_ok_and(|hmac| hmac == *expected)
    }

    // `matches` against tables other than the embedded one, which no public API can reach: the
    // build guarantees the embedded table matches.
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_changed_table_does_not_match() {
            assert!(matches(&TABLE, &EXPECTED_MODULE_HMAC));
            let mut expected = EXPECTED_MODULE_HMAC;
            expected[63] ^= 1;
            assert!(!matches(&TABLE, &expected));
            let mut table = TABLE;
            table[0].hmac[0] ^= 1;
            assert!(!matches(&table, &EXPECTED_MODULE_HMAC));
            let mut table = TABLE;
            table.swap(0, 1);
            assert!(!matches(&table, &EXPECTED_MODULE_HMAC));
        }
    }
}
