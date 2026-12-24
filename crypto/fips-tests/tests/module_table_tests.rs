//! The embedded source pin of `bouncycastle-fips`: the table against the sources in this
//! checkout, the module HMAC against the build-time encoding and the independent script, the
//! external crates against the lock of a program that uses the module alone, and the boundary
//! crates' features in the toolchain record. `Cargo.toml` says why they are in a crate of their
//! own.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

#[path = "../../fips/tests/common/module_lock.rs"]
mod module_lock;

use bouncycastle_fips::{
    ModuleTableEntry, external_crates, module_hmac, module_info, module_table, power_on_self_tests,
    toolchain,
};
use bouncycastle_fips_build::{
    BOUNDARY, BoundaryCrate, EXTERNAL_PINS, MODULE_CRATE, UNHASHED_MODULE_FILE,
    UNHASHED_MODULE_FILE_CRATE, build_table, dep_var_links, external_hmac, hex, parse_expected,
    read_crate,
};

fn crypto_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The directory of a boundary crate in this checkout: `bouncycastle-digest` is `crypto/digest`.
fn crate_dir(package: &str) -> PathBuf {
    crypto_dir().join(package.strip_prefix("bouncycastle-").unwrap())
}

/// The table recomputed from this checkout with the build script's code.
fn recomputed_table() -> Vec<(String, [u8; 64])> {
    let crates: Vec<BoundaryCrate> = BOUNDARY
        .iter()
        .map(|package| {
            let (manifest, files) = read_crate(&crate_dir(package)).unwrap();
            let dep_links = manifest.links.as_deref().map(dep_var_links);
            BoundaryCrate { dep_links, manifest, files }
        })
        .collect();
    build_table(&crates).unwrap()
}

fn embedded_table() -> Vec<(String, [u8; 64])> {
    module_table().iter().map(|e| (e.package.to_string(), e.hmac)).collect()
}

#[test]
fn the_table_pins_the_sources_of_this_checkout() {
    assert_eq!(embedded_table(), recomputed_table());
}

/// The run-time encoding of the module HMAC is the build-time one, with or without power-on.
#[test]
fn the_module_hmac_is_derived_from_the_table() {
    assert_eq!(module_hmac(), Ok(bouncycastle_fips_build::module_hmac(&embedded_table())));
    power_on_self_tests().expect("self-tests pass");
    assert_eq!(module_hmac(), Ok(bouncycastle_fips_build::module_hmac(&embedded_table())));
}

/// `ModuleInfo` holds the public values and prints them in the independent script's format,
/// then the toolchain record.
#[test]
fn module_info_prints_the_table_the_module_hmac_and_the_toolchain() {
    let info = module_info().expect("HMAC-SHA-512 passes");
    assert_eq!(info.table, module_table());
    assert_eq!(Ok(info.module_hmac), module_hmac());
    assert_eq!(info.toolchain, toolchain());
    assert_eq!(info.external, external_crates());

    let mut expected = expected_script_output();
    let t = toolchain();
    let on = |set: bool| if set { "on" } else { "off" };
    expected.push_str(&format!(
        "toolchain.rustc {}\ntoolchain.host {}\ntoolchain.target {}\ntoolchain.opt-level {}\n\
         toolchain.profile {}\ntoolchain.features{}\n\
         toolchain.cfg.bouncycastle_fips_integrity {}\n\
         toolchain.cfg.bouncycastle_fips_validated {}\n\
         toolchain.cfg.bouncycastle_fips_corrupt_kat {}\n\
         toolchain.target-features{}\ntoolchain.rustflags{}\n",
        t.rustc,
        t.host,
        t.target,
        t.opt_level,
        t.profile,
        t.features.iter().map(|f| format!(" {f}")).collect::<String>(),
        on(t.fips_integrity),
        on(t.fips_validated),
        if t.fips_corrupt_kat.is_empty() {
            "off".to_string()
        } else {
            t.fips_corrupt_kat.join(",")
        },
        t.target_features.iter().map(|f| format!(" {f}")).collect::<String>(),
        t.rustflags.iter().map(|f| format!(" {f:?}")).collect::<String>()
    ));
    assert_eq!(info.to_string(), expected);
}

#[test]
fn the_table_is_the_boundary_and_the_external_crates_in_bytewise_order() {
    let names: Vec<&str> = module_table().iter().map(|e: &ModuleTableEntry| e.package).collect();
    let expected: Vec<&str> = BOUNDARY.into_iter().chain(EXTERNAL_PINS.map(|p| p.name)).collect();
    assert_eq!(names, expected);
    assert!(names.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()));
}

/// The external crates are the pins, and their rows are made from them.
#[test]
fn the_external_crates_are_the_pins() {
    assert_eq!(external_crates().len(), EXTERNAL_PINS.len());
    for (e, pin) in external_crates().iter().zip(EXTERNAL_PINS) {
        assert_eq!(
            (e.package, e.version, hex(&e.checksum)),
            (pin.name, pin.version, pin.checksum.to_string())
        );
        let row = module_table().iter().find(|r| r.package == e.package).unwrap();
        assert_eq!(row.hmac, external_hmac(e.package, e.version, &e.checksum));
    }
}

/// The workspace's lock, which Cargo has resolved under this crate's `=` pins to build this test,
/// trimmed to a program that uses the module alone (see `common/module_lock.rs`), once per test
/// run.
fn module_lock() -> &'static Path {
    static LOCK: OnceLock<PathBuf> = OnceLock::new();
    LOCK.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("module-table-tests-lock");
        module_lock::module_lock(&crypto_dir().join(".."), &dir)
    })
}

/// `dev_scripts/fips_module_hmac.py` over the boundary crates of this checkout and `lock`. The
/// tests that use it are the only check that EXTERNAL_PINS match a real lock file, so they fail,
/// rather than pass without checking, where there is no `python3`.
fn run_script(lock: &Path) -> Output {
    run_script_writing(lock, None)
}

/// [`run_script`], with `--write-expected write_to` if given.
fn run_script_writing(lock: &Path, write_to: Option<&Path>) -> Output {
    let script = crypto_dir().join("../dev_scripts/fips_module_hmac.py");
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(&script);
    if let Some(path) = write_to {
        cmd.arg("--write-expected").arg(path);
    }
    cmd.arg("--lock").arg(lock);
    for package in BOUNDARY {
        cmd.arg(crate_dir(package));
    }
    cmd.output().unwrap_or_else(|e| {
        panic!(
            "python3 could not be run ({e}): this test needs python3 on the PATH to check the \
             module table against dev_scripts/fips_module_hmac.py; install it"
        )
    })
}

/// What the script prints for the embedded table, module HMAC and external crates.
fn expected_script_output() -> String {
    let mut expected = String::new();
    for e in module_table() {
        expected.push_str(&format!("{} {}\n", e.package, hex(&e.hmac)));
    }
    let module = bouncycastle_fips_build::module_hmac(&embedded_table());
    expected.push_str(&format!("module-hmac {}\n", hex(&module)));
    for e in external_crates() {
        expected.push_str(&format!("external {} {} {}\n", e.package, e.version, hex(&e.checksum)));
    }
    expected
}

/// `dev_scripts/fips_module_hmac.py`, the independent recomputation, over the boundary crates of
/// this checkout and the module's lock prints exactly the embedded table, the module HMAC and
/// the pins: the lock and EXTERNAL_PINS agree.
#[test]
fn the_independent_script_agrees() {
    let output = run_script(module_lock());
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected_script_output());
}

/// CI computes the module HMAC of its checkout with the script and writes it over its copy of
/// `expected_module_hmac.hex` with `--write-expected`. The checked-in file is in the form the
/// build reads, and what the script writes is that form, whole, for the module HMAC of this
/// checkout.
#[test]
fn the_script_writes_the_expected_module_hmac_as_the_build_reads_it() {
    let checked_in = crate_dir(UNHASHED_MODULE_FILE_CRATE).join(UNHASHED_MODULE_FILE);
    let original = fs::read_to_string(&checked_in).unwrap();
    let published = parse_expected(&original).unwrap();
    assert_eq!(original, format!("{}\n", hex(&published)));

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("write-expected");
    fs::create_dir_all(&dir).unwrap();
    let copy = dir.join(UNHASHED_MODULE_FILE);
    fs::write(&copy, "not the value\nnor one line\n").unwrap();
    let output = run_script_writing(module_lock(), Some(&copy));
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // It prints what it prints without the option.
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected_script_output());
    let module = bouncycastle_fips_build::module_hmac(&embedded_table());
    let written = fs::read_to_string(&copy).unwrap();
    assert_eq!(written, format!("{}\n", hex(&module)));
    assert_eq!(parse_expected(&written), Ok(module));
}

/// A copy of the module's lock with `from` replaced by `to`, in a directory of its own.
fn changed_lock(name: &str, from: &str, to: &str) -> PathBuf {
    let text = fs::read_to_string(module_lock()).unwrap();
    assert!(text.contains(from), "{from}");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("changed-locks").join(name);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("Cargo.lock");
    fs::write(&path, text.replacen(from, to, 1)).unwrap();
    path
}

/// The `getrandom` pin, by name.
fn getrandom_pin() -> bouncycastle_fips_build::ExternalPin {
    EXTERNAL_PINS.into_iter().find(|p| p.name == "getrandom").unwrap()
}

/// A lock with another version or checksum of an external crate gives another module HMAC, and
/// the script prints what it read; so a program built from it does not match the published one.
#[test]
fn the_script_on_a_changed_version_or_checksum() {
    let getrandom = getrandom_pin();
    let checksum = format!("checksum = \"{}\"", getrandom.checksum);
    let mut other = getrandom.checksum.to_string();
    other.replace_range(0..1, if other.starts_with('0') { "1" } else { "0" });
    let pinned = format!("name = \"getrandom\"\nversion = \"{}\"", getrandom.version);
    let cases = [
        (
            "checksum",
            checksum.clone(),
            format!("checksum = \"{other}\""),
            getrandom.version,
            other.clone(),
        ),
        (
            "version",
            pinned.clone(),
            "name = \"getrandom\"\nversion = \"0.4.99\"".to_string(),
            "0.4.99",
            getrandom.checksum.to_string(),
        ),
    ];
    let expected = expected_script_output();
    for (name, from, to, version, sum) in cases {
        let lock = changed_lock(name, &from, &to);
        let output = run_script(&lock);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let printed = String::from_utf8(output.stdout).unwrap();
        assert_ne!(printed, expected, "{name}");
        let module =
            |s: &str| s.lines().find(|l| l.starts_with("module-hmac ")).unwrap().to_string();
        assert_ne!(module(&printed), module(&expected), "{name}");
        assert!(printed.contains(&format!("external getrandom {version} {sum}\n")), "{printed}");
        // The boundary crates' rows are untouched.
        let boundary_rows = |s: &str| s.lines().take(BOUNDARY.len()).collect::<Vec<_>>().join("\n");
        assert_eq!(boundary_rows(&printed), boundary_rows(&expected), "{name}");
        fs::remove_dir_all(lock.parent().unwrap()).unwrap();
    }
}

/// The script refuses a lock in which an external crate is not the crates.io package with a
/// checksum: a `[patch]` from git or a path, another registry, or no checksum.
#[test]
fn the_script_refuses_what_is_not_from_crates_io() {
    let getrandom = getrandom_pin();
    let checksum = format!("checksum = \"{}\"\n", getrandom.checksum);
    let unsourced = format!("name = \"getrandom\"\nversion = \"{}\"\n", getrandom.version);
    let source =
        format!("{unsourced}source = \"registry+https://github.com/rust-lang/crates.io-index\"\n");
    let no_checksum = format!("getrandom {} has no checksum", getrandom.version);
    for (name, from, to, wanted) in [
        (
            "git",
            source.clone(),
            source.replace(
                "registry+https://github.com/rust-lang/crates.io-index",
                "git+https://example.com/getrandom#0123",
            ),
            "is not a crates.io package",
        ),
        ("path", source.clone(), unsourced.clone(), "is not a crates.io package (source a path)"),
        (
            "registry",
            source.clone(),
            source.replace("crates.io-index", "other-index"),
            "is not a crates.io package",
        ),
        ("no-checksum", checksum.clone(), String::new(), no_checksum.as_str()),
    ] {
        let lock = changed_lock(name, &from, &to);
        let output = run_script(&lock);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{name}");
        assert!(stderr.contains(wanted), "{name}: {stderr}");
        fs::remove_dir_all(lock.parent().unwrap()).unwrap();
    }
}

/// The boundary crates' features: one entry per boundary crate other than this one, whose own
/// are `features`, in table order, each sorted; the family crates' `fips` features on, which this
/// crate turns on.
#[test]
fn the_crate_features_in_the_record() {
    let t = toolchain();
    let packages: Vec<&str> = t.crate_features.iter().map(|c| c.package).collect();
    let dependencies: Vec<&str> = BOUNDARY.into_iter().filter(|p| *p != MODULE_CRATE).collect();
    assert_eq!(packages, dependencies);
    for c in t.crate_features {
        assert!(c.features.is_sorted(), "{c:?}");
    }
    for package in [
        "bouncycastle-core", "bouncycastle-digest", "bouncycastle-ec", "bouncycastle-rng",
        "bouncycastle-symmetric",
    ] {
        let c = t.crate_features.iter().find(|c| c.package == package).unwrap();
        assert!(c.features.contains(&"fips"), "{c:?}");
    }
}
