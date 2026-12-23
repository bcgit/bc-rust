//! The forms of a normal dependency that Cargo accepts but neither manifest reader reads, given
//! from outside the dependency table: [`parse_manifest`] and `dev_scripts/fips_module_hmac.py`
//! both refuse each, naming its line, rather than miss the dependency; and both still read the
//! nearby forms that are not dependencies of the crate.

use bouncycastle_fips_build::parse_manifest;

mod common;
use common::{PACKAGE, fixture, run_script};

const REFUSED: &str = "dependencies given by a dotted key or an inline table from outside their \
                       [dependencies] or [target.<cfg>.dependencies] table are not supported";

/// Each refused form, as a whole manifest, and the line it is on.
fn refused_forms() -> Vec<(&'static str, String, usize)> {
    let package = format!("[package]\nname = \"{PACKAGE}\"\n");
    vec![
        ("top-dotted", format!("dependencies.zeroize = \"1\"\n{package}"), 1),
        ("top-inline", format!("dependencies = {{ zeroize = \"1\" }}\n{package}"), 1),
        (
            "top-target-dotted",
            format!("target.'cfg(unix)'.dependencies.zeroize = \"1\"\n{package}"),
            1,
        ),
        (
            "target-dotted",
            format!("{package}[target.'cfg(unix)']\ndependencies.zeroize = \"1\"\n"),
            4,
        ),
        (
            "target-dotted-version",
            format!("{package}[target.'cfg(unix)']\ndependencies.zeroize.version = \"1\"\n"),
            4,
        ),
        (
            "target-inline",
            format!("{package}[target.'cfg(unix)']\ndependencies = {{ zeroize = \"1\" }}\n"),
            4,
        ),
        (
            "target-table",
            format!("{package}[target]\n'cfg(unix)'.dependencies.zeroize = \"1\"\n"),
            4,
        ),
        (
            "dependency-subtable",
            format!("{package}[target.'cfg(unix)'.dependencies.zeroize.features]\nx = 1\n"),
            4,
        ),
    ]
}

#[test]
fn parse_manifest_refuses_each_form() {
    for (name, manifest, line) in refused_forms() {
        let e = parse_manifest(&manifest).unwrap_err();
        assert_eq!(e, format!("line {line}: {REFUSED}"), "{name}");
    }
}

#[test]
fn the_script_refuses_each_form() {
    for (name, manifest, line) in refused_forms() {
        let dir = fixture("manifest-forms-tests", name, &manifest);
        let output = run_script(&dir);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{name}: {}", String::from_utf8_lossy(&output.stdout));
        assert!(
            stderr.contains(&format!("Cargo.toml: line {line}: {REFUSED}")),
            "{name}: {stderr}"
        );
    }
}

/// Keys that look alike but are not normal dependencies of the crate, and the forms both read.
#[test]
fn nearby_forms_are_read() {
    let manifest = format!(
        "[package]\nname = \"{PACKAGE}\"\n[package.metadata.x]\ndependencies = {{ y = \"1\" }}\n\
         [dev-dependencies]\ndependencies.y = \"1\"\n[target.'cfg(unix)'.dev-dependencies]\n\
         z = \"1\"\n[target.'cfg(unix)'.build-dependencies.w]\nversion = \"1\"\n\
         [target.'cfg(unix)'.dependencies.zeroize]\nversion = \"1\"\n"
    );
    let m = parse_manifest(&manifest).unwrap();
    assert_eq!(m.normal_deps, ["zeroize"]);
    // The script reads it too, and then, rightly, finds `zeroize` missing from the fixture's lock.
    let output = run_script(&fixture("manifest-forms-tests", "nearby", &manifest));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("dependency zeroize is not in the lock"), "{stderr}");
}
