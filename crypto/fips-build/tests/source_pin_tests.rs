//! The build script's logic (`bouncycastle-fips-build`), fed its inputs directly: the per-crate
//! and module HMACs against values from the independent `dev_scripts/fips_module_hmac.py`, their
//! independence from input order, what a one-byte edit changes, the closure check, the external
//! crates' rows and `=` requirements, the validated-build gate and the manifest reader.
//!
//! In a test build the helper's SHA-512 is the gated one (`bouncycastle-digest/fips` unifies,
//! through the dev-dependency on `bouncycastle-fips`), which runs its self-test on first use.

use std::path::Path;

use bouncycastle_fips_build::{
    BOUNDARY, BoundaryCrate, CHECKSUM_LEN, CORRUPTIBLE_KATS, EXTERNAL_PINS, HMAC_LEN, MODULE_CRATE,
    Manifest, SourceFile, Toolchain, UNHASHED_MODULE_FILE, build_table, check_closure,
    check_expected, check_pins, crate_hmac, crlf_to_lf, dep_var_links, external_hmac,
    external_rows, hex, module_hmac, parse_checksum, parse_corrupt_kat, parse_encoded_rustflags,
    parse_expected, parse_features, parse_manifest, render,
};

fn file(path: &str, bytes: &[u8]) -> SourceFile {
    SourceFile { path: path.to_string(), bytes: bytes.to_vec() }
}

fn unhex(s: &str) -> [u8; HMAC_LEN] {
    let mut out = [0u8; HMAC_LEN];
    assert_eq!(s.len(), 2 * HMAC_LEN);
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// Fixture crate `a`: CRLF and LF files, a nested directory, and `src/B.rs`, which sorts before
/// `src/lib.rs` bytewise (upper case first) but not case-insensitively.
fn kat_crate_a() -> Vec<SourceFile> {
    vec![
        file("Cargo.toml", b"[package]\nname = \"bouncycastle-kat-a\"\n"),
        file("build.rs", b"fn main() {}\r\n"),
        file("src/lib.rs", b"//! A.\r\n//! Two lines.\r\n"),
        file("src/z/mod.rs", b"pub fn z() {}\n"),
        file("src/B.rs", b"B"),
    ]
}

/// Fixture crate `b`: an empty file, and a lone CR before a CRLF.
fn kat_crate_b() -> Vec<SourceFile> {
    vec![
        file("Cargo.toml", b"[package]\nname = \"bouncycastle-kat-b\"\n"),
        file("build.rs", b""),
        file("src/lib.rs", b"\r\r\n"),
    ]
}

// Computed by dev_scripts/fips_module_hmac.py over the fixture crates above, written to disk.
const KAT_A: &str = "166c390b5412d9426e4e369fd2aafc4c1c79bdb0aa6db0fd6cbd884310bc2181\
                     7fa37ce803eea409d8965d11179d884a0cda9cd3d31dd7c68b4cc72e5ef2044c";
const KAT_B: &str = "d5ca2cfc8deaa789fb3496b83ec53696bea8d4772e6ee47f7a76368140cafa77\
                     6c98b97594f60b61244ed7655bfda7fb4322cc637e195245b81b63e9968995b4";
const KAT_MODULE: &str = "9f8fc3c1a342d2dd9072567d898877bbc2de6ea03db36d065ff5aef0dd8e945f\
                          f6904448589f8fd491bab743ac5d5f1058108c95d766529518a013670eaaaf68";

#[test]
fn hmacs_match_the_independent_script() {
    let a = crate_hmac(&kat_crate_a());
    let b = crate_hmac(&kat_crate_b());
    assert_eq!(a, unhex(KAT_A));
    assert_eq!(b, unhex(KAT_B));
    let table = vec![("bouncycastle-kat-a".to_string(), a), ("bouncycastle-kat-b".to_string(), b)];
    assert_eq!(module_hmac(&table), unhex(KAT_MODULE));
    assert_eq!(hex(&module_hmac(&table)), KAT_MODULE.replace(char::is_whitespace, ""));
}

#[test]
fn crlf_becomes_lf_and_nothing_else_changes() {
    assert_eq!(crlf_to_lf(b"a\r\nb\rc\n\r\n\r"), b"a\nb\rc\n\n\r");
    assert_eq!(crlf_to_lf(b"\r\r\n"), b"\r\n");
    assert_eq!(crlf_to_lf(b""), b"");
    let lf: Vec<SourceFile> = kat_crate_a()
        .into_iter()
        .map(|f| SourceFile { bytes: crlf_to_lf(&f.bytes), ..f })
        .collect();
    assert_eq!(crate_hmac(&lf), unhex(KAT_A));
}

/// The index of the module's own crate in BOUNDARY and in [`boundary`].
const MODULE: usize = 3;

/// The boundary as fake crates, one file each, in table order. The module's own crate, at
/// [`MODULE`], has no `links` key and is named by no DEP_ variable, as build.rs reads it.
fn boundary() -> Vec<BoundaryCrate> {
    assert_eq!(BOUNDARY[MODULE], MODULE_CRATE);
    BOUNDARY
        .iter()
        .map(|name| BoundaryCrate {
            dep_links: (*name != MODULE_CRATE).then(|| dep_var_links(&name.replace('-', "_"))),
            manifest: Manifest {
                name: name.to_string(),
                links: (*name != MODULE_CRATE).then(|| name.replace('-', "_")),
                normal_deps: vec!["bouncycastle-core".to_string(), "getrandom".to_string()],
                requirements: vec![],
            },
            files: vec![
                file("Cargo.toml", name.as_bytes()),
                file("build.rs", b"fn main() {}\n"),
                file("src/lib.rs", b"//! lib\n"),
                file("src/a.rs", b"//! a\n"),
            ],
        })
        .collect()
}

/// A fixed shuffle of `v`, different from reversal, for `seed` > 0.
fn shuffled<T: Clone>(v: &[T], seed: usize) -> Vec<T> {
    let mut out = v.to_vec();
    let n = out.len();
    for i in (1..n).rev() {
        out.swap(i, (i * 7 + seed * 13) % (i + 1));
    }
    out
}

#[test]
fn shuffled_inputs_give_the_same_table_and_module_hmac() {
    let crates = boundary();
    let table = build_table(&crates).unwrap();
    let names: Vec<&str> = table.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, table_names(), "the table is BOUNDARY, then EXTERNAL_PINS");
    let mut sorted = names.clone();
    sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    assert_eq!(names, sorted, "BOUNDARY is bytewise sorted");
    let module = module_hmac(&table);

    for seed in 1..6 {
        let mut input = shuffled(&crates, seed);
        assert_ne!(
            input.iter().map(|c| c.manifest.name.clone()).collect::<Vec<_>>(),
            BOUNDARY,
            "seed {seed} shuffles"
        );
        for c in &mut input {
            c.files = shuffled(&c.files, seed);
        }
        let t = build_table(&input).unwrap();
        assert_eq!(t, table, "seed {seed}");
        assert_eq!(module_hmac(&t), module, "seed {seed}");
    }
    let mut reversed = crates.clone();
    reversed.reverse();
    for c in &mut reversed {
        c.files.reverse();
    }
    assert_eq!(build_table(&reversed).unwrap(), table);
}

#[test]
fn table_order_is_part_of_the_module_hmac() {
    let table = build_table(&boundary()).unwrap();
    let mut swapped = table.clone();
    swapped.swap(0, 1);
    assert_ne!(module_hmac(&swapped), module_hmac(&table));
}

#[test]
fn one_byte_edit_changes_only_its_entry_and_the_module_hmac() {
    let crates = boundary();
    let table = build_table(&crates).unwrap();
    let module = module_hmac(&table);
    for (c, f) in [(0, 0), (4, 1), (6, 3)] {
        let mut edited = crates.clone();
        edited[c].files[f].bytes[0] ^= 1;
        let t = build_table(&edited).unwrap();
        for (i, (row, original)) in t.iter().zip(&table).enumerate() {
            assert_eq!(row.0, original.0);
            assert_eq!(row.1 == original.1, i != c, "crate {i} after editing crate {c}");
        }
        assert_ne!(module_hmac(&t), module);
    }
    // A file's path and its length are hashed too, not only its bytes.
    let mut renamed = crates.clone();
    renamed[2].files[3].path = "src/b.rs".to_string();
    assert_ne!(build_table(&renamed).unwrap()[2].1, table[2].1);
    let mut moved = crates.clone();
    moved[2].files[2].bytes = b"//! lib\n//! a\n".to_vec();
    moved[2].files[3].bytes = Vec::new();
    assert_ne!(build_table(&moved).unwrap()[2].1, table[2].1);
    let mut added = crates;
    added[5].files.push(file("src/new.rs", b""));
    assert_ne!(build_table(&added).unwrap()[5].1, table[5].1);
}

fn closure_errors(crates: &[BoundaryCrate]) -> String {
    let e = check_closure(crates).unwrap_err();
    assert_eq!(build_table(crates).unwrap_err(), e);
    e
}

#[test]
fn closure_check_accepts_the_boundary() {
    assert_eq!(check_closure(&boundary()), Ok(()));
}

#[test]
fn an_unlisted_dependency_fails() {
    let mut crates = boundary();
    crates[2].manifest.normal_deps.push("bouncycastle-pkix".to_string());
    let e = closure_errors(&crates);
    assert!(e.contains("`bouncycastle-ec` depends on `bouncycastle-pkix`"), "{e}");
    // An external crate that is not pinned is as unlisted as an internal one.
    let mut crates = boundary();
    crates[4].manifest.normal_deps.push("zeroize".to_string());
    let e = closure_errors(&crates);
    assert!(e.contains("depends on `zeroize`") && e.contains("EXTERNAL_PINS"), "{e}");
    // A pinned one may be a direct dependency of any boundary crate.
    let mut crates = boundary();
    crates[4].manifest.normal_deps.push("libc".to_string());
    crates[3].manifest.normal_deps.push("r-efi".to_string());
    assert_eq!(check_closure(&crates), Ok(()));
}

/// BOUNDARY then the external crates' names: the table order, since every `bouncycastle-` name
/// sorts before the external ones.
fn table_names() -> Vec<&'static str> {
    let names: Vec<&str> = BOUNDARY.into_iter().chain(EXTERNAL_PINS.map(|p| p.name)).collect();
    assert!(names.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()), "{names:?}");
    names
}

/// The pins as the module's lock has them (crypto/fips/EXTERNAL_CRATES.md); the lock
/// itself is checked against the table through the independent script, in module_table_tests.rs.
#[test]
fn the_external_pins() {
    let pins: Vec<(&str, &str)> = EXTERNAL_PINS.iter().map(|p| (p.name, p.version)).collect();
    assert_eq!(
        pins,
        [("cfg-if", "1.0.5"), ("getrandom", "0.4.4"), ("libc", "0.2.191"), ("r-efi", "7.2.0")]
    );
    for pin in EXTERNAL_PINS {
        assert_eq!(hex(&parse_checksum(pin.checksum).unwrap()), pin.checksum);
    }
}

// The getrandom row, from dev_scripts/fips_module_hmac.py over the module's lock.
const KAT_GETRANDOM: &str = "bdc3c3614d734946608b9cc568e71132f73a579bd88a51c4c91cafb1b7ef688d\
                             989805ec00fb02f1afa1b52d50455f951924734c28c69ee8f9ae634af45de80b";

#[test]
fn an_external_row_pins_the_name_the_version_and_the_checksum() {
    let pin = EXTERNAL_PINS[1];
    let checksum = parse_checksum(pin.checksum).unwrap();
    let row = external_hmac(pin.name, pin.version, &checksum);
    assert_eq!(row, unhex(&KAT_GETRANDOM.replace(' ', "")));
    assert_eq!(external_rows()[1], (pin.name.to_string(), row));

    // A changed version, checksum or name is a different row.
    assert_ne!(external_hmac(pin.name, "0.4.5", &checksum), row);
    for i in [0, 17, CHECKSUM_LEN - 1] {
        let mut other = checksum;
        other[i] ^= 1;
        assert_ne!(external_hmac(pin.name, pin.version, &other), row, "byte {i}");
    }
    assert_ne!(external_hmac("getrandon", pin.version, &checksum), row);
    // The zero bytes separate the fields: moving a character across one changes the row.
    assert_ne!(external_hmac("getrandom0", ".4.4", &checksum), row);

    // And so a different module HMAC.
    let table = build_table(&boundary()).unwrap();
    let mut changed = table.clone();
    let at = changed.iter().position(|(n, _)| n == "getrandom").unwrap();
    changed[at].1 = external_hmac(pin.name, "0.4.5", &checksum);
    assert_ne!(module_hmac(&changed), module_hmac(&table));
}

#[test]
fn checksums_are_64_lowercase_hex_digits() {
    let mut expected = [0u8; CHECKSUM_LEN];
    expected[0] = 0xab;
    expected[CHECKSUM_LEN - 1] = 0x09;
    let text = format!("ab{}09", "0".repeat(60));
    assert_eq!(parse_checksum(&text), Ok(expected));
    for bad in
        [&text[2..], &format!("{text}00"), &text.replace("ab", "AB"), &text.replace("ab", "ag")]
    {
        assert!(parse_checksum(bad).is_err(), "{bad}");
    }
}

/// A manifest of bouncycastle-fips with the given `[target.'cfg(any())'.dependencies]` lines.
fn fips_manifest(pins: &str) -> Manifest {
    parse_manifest(&format!(
        "[package]\nname = \"bouncycastle-fips\"\n[dependencies]\nbouncycastle-core = {{ path = \
         \"../core\" }}\n[target.'cfg(any())'.dependencies]\n{pins}"
    ))
    .unwrap()
}

const PINS: &str = "cfg-if = \"=1.0.5\"\ngetrandom = \"=0.4.4\"\nlibc = \"=0.2.191\"\n\
                    r-efi = \"=7.2.0\"\n";

#[test]
fn the_fips_manifest_asks_for_the_pinned_versions() {
    assert_eq!(check_pins(&fips_manifest(PINS)), Ok(()));
    // The real one, which crypto/fips/build.rs checks too.
    let own = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../fips/Cargo.toml"))
        .unwrap();
    assert_eq!(check_pins(&parse_manifest(&own).unwrap()), Ok(()));
    // The inline-table form is read too.
    let inline = PINS.replace("libc = \"=0.2.191\"", "libc = { version = \"=0.2.191\" }");
    assert_eq!(check_pins(&fips_manifest(&inline)), Ok(()));
}

#[test]
fn a_changed_or_missing_version_requirement_fails() {
    // Another version, the same version without `=`, and a second, looser requirement.
    for (pins, wanted) in [
        (PINS.replace("=0.4.4", "=0.4.5"), "asks for `getrandom = \"=0.4.5\"`"),
        (PINS.replace("=0.4.4", "0.4.4"), "asks for `getrandom = \"0.4.4\"`"),
        (format!("{PINS}[dependencies]\nlibc = \"0.2\"\n"), "asks for `libc = \"0.2\"`"),
    ] {
        let e = check_pins(&fips_manifest(&pins)).unwrap_err();
        assert!(e.contains(wanted) && e.contains("EXTERNAL_PINS"), "{e}");
        assert_eq!(e.lines().count(), 1, "{e}");
    }
    let missing = PINS.replace("r-efi = \"=7.2.0\"\n", "");
    let e = check_pins(&fips_manifest(&missing)).unwrap_err();
    assert!(e.contains("`r-efi` is pinned to 7.2.0") && e.contains("does not ask for it"), "{e}");
    // Every problem is reported.
    let e = check_pins(&fips_manifest("")).unwrap_err();
    assert_eq!(e.lines().count(), EXTERNAL_PINS.len(), "{e}");
}

#[test]
fn a_missing_crate_fails() {
    // What a boundary crate without a `links` key looks like here: Cargo sets no DEP_ variable.
    let mut crates = boundary();
    crates.remove(8);
    let e = closure_errors(&crates);
    assert!(
        e.contains(
            "`bouncycastle-rng` is in the module boundary but no DEP_BOUNCYCASTLE_RNG_SRC_DIR"
        ),
        "{e}"
    );
}

#[test]
fn an_unlisted_crate_fails() {
    let mut crates = boundary();
    let mut extra = crates[0].clone();
    extra.manifest.name = "bouncycastle-pkix".to_string();
    extra.manifest.links = Some("bouncycastle_pkix".to_string());
    extra.dep_links = Some("BOUNCYCASTLE_PKIX".to_string());
    crates.push(extra);
    assert!(closure_errors(&crates).contains(
        "`bouncycastle-pkix` (DEP_BOUNCYCASTLE_PKIX_SRC_DIR) is not in the module boundary"
    ));
}

#[test]
fn a_crate_found_twice_fails() {
    let mut crates = boundary();
    crates.push(crates[0].clone());
    assert!(closure_errors(&crates).contains("`bouncycastle-core` was found twice"));
}

#[test]
fn a_wrong_or_missing_links_key_fails() {
    let mut crates = boundary();
    crates[1].manifest.links = None;
    assert!(
        closure_errors(&crates)
            .contains("`bouncycastle-digest` must have `links = \"bouncycastle_digest\"`")
    );
    let mut crates = boundary();
    crates[1].manifest.links = Some("bouncycastle_digest2".to_string());
    assert!(closure_errors(&crates).contains("must have `links"));
    let mut crates = boundary();
    crates[1].dep_links = Some("BOUNCYCASTLE_DIGEST2".to_string());
    assert!(
        closure_errors(&crates)
            .contains("`bouncycastle-digest` was named by DEP_BOUNCYCASTLE_DIGEST2_SRC_DIR")
    );
}

#[test]
fn every_problem_is_reported() {
    let mut crates = boundary();
    crates[0].manifest.normal_deps.push("x".to_string());
    crates[0].manifest.normal_deps.push("y".to_string());
    crates.remove(1);
    let e = closure_errors(&crates);
    assert_eq!(e.lines().count(), 3, "{e}");
}

/// The module's own crate is in the table, and its row hashes every file it is given, as every
/// other crate's does: the published module HMAC is not one of them, being outside what
/// `read_crate` reads (hashed_files_tests.rs).
#[test]
fn the_module_crate_has_a_row_over_all_its_files() {
    let crates = boundary();
    let table = build_table(&crates).unwrap();
    assert_eq!(table[MODULE].0, MODULE_CRATE);
    assert_eq!(table[MODULE].1, crate_hmac(&crates[MODULE].files));

    // Each of its files, a self-test list in src/lib.rs, say, changes its row and the module HMAC.
    for i in 0..crates[MODULE].files.len() {
        let mut edited = crates.clone();
        edited[MODULE].files[i].bytes[0] ^= 1;
        let t = build_table(&edited).unwrap();
        assert_ne!(t[MODULE].1, table[MODULE].1, "file {i}");
        assert_ne!(module_hmac(&t), module_hmac(&table), "file {i}");
    }
}

/// The module's own crate is read from build.rs's own directory, every other crate through its
/// `links` key; its normal dependencies are held to the closure like any other crate's.
#[test]
fn the_module_crate_is_read_apart_and_held_to_the_closure() {
    let mut crates = boundary();
    crates.remove(MODULE);
    let e = closure_errors(&crates);
    assert!(e.contains("`bouncycastle-fips`, the module's own crate, has no row"), "{e}");
    assert_eq!(e.lines().count(), 1, "{e}");

    let mut crates = boundary();
    crates[MODULE].dep_links = Some("BOUNCYCASTLE_FIPS".to_string());
    crates[MODULE].manifest.links = Some("bouncycastle_fips".to_string());
    let e = closure_errors(&crates);
    assert!(e.contains("`bouncycastle-fips` was named by DEP_BOUNCYCASTLE_FIPS_SRC_DIR"), "{e}");
    assert_eq!(e.lines().count(), 1, "{e}");

    let mut crates = boundary();
    crates[0].dep_links = None;
    let e = closure_errors(&crates);
    assert!(e.contains("`bouncycastle-core` was not named by a DEP_<LINKS>_SRC_DIR"), "{e}");
    assert_eq!(e.lines().count(), 1, "{e}");

    let mut crates = boundary();
    crates[MODULE].manifest.normal_deps.push("zeroize".to_string());
    let e = closure_errors(&crates);
    assert!(e.contains("`bouncycastle-fips` depends on `zeroize`"), "{e}");
}

#[test]
fn dep_var_names_follow_cargo() {
    assert_eq!(dep_var_links("bouncycastle_fips_image"), "BOUNCYCASTLE_FIPS_IMAGE");
    assert_eq!(dep_var_links("a-b_c"), "A_B_C");
}

#[test]
fn the_validated_gate() {
    let module = [7u8; HMAC_LEN];
    // Off: nothing is compared.
    let file = Path::new("some/crate").join(UNHASHED_MODULE_FILE);
    assert_eq!(check_expected(&module, None, &file), Ok(()));
    // On: the published constant must match.
    assert_eq!(check_expected(&module, Some(&module), &file), Ok(()));
    let mut other = module;
    other[HMAC_LEN - 1] ^= 1;
    let e = check_expected(&module, Some(&other), &file).unwrap_err();
    assert!(e.contains(&hex(&module)) && e.contains(&hex(&other)), "{e}");
    // The value of these sources comes first, and the message says where the file that holds
    // it is.
    assert!(e.find(&hex(&module)).unwrap() < e.find(&hex(&other)).unwrap(), "{e}");
    let path = file.display().to_string();
    assert!(e.contains(&path) && e.contains("write the first value"), "{e}");
}

/// The published module HMAC is read from 128 lowercase hex digits and one line end, and from
/// nothing else, so that the file cannot hold anything but the value.
#[test]
fn the_published_value_is_128_lowercase_hex_digits_and_a_line_end() {
    let module: [u8; HMAC_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
    let digits = hex(&module);
    assert_eq!(digits.len(), 128);
    for end in ["", "\n", "\r\n"] {
        assert_eq!(parse_expected(&format!("{digits}{end}")), Ok(module), "{end:?}");
    }
    assert_eq!(parse_expected(&format!("{}\n", "0".repeat(128))), Ok([0; HMAC_LEN]));
    assert_eq!(parse_expected(&format!("{}\n", "f".repeat(128))), Ok([0xff; HMAC_LEN]));
    assert_eq!(
        parse_expected(&format!("{}\n", "0123456789abcdef".repeat(8))),
        Ok(unhex(&"0123456789abcdef".repeat(8)))
    );

    let bad = [
        String::new(),
        "\n".to_string(),
        format!("{digits}\r"),
        format!("{digits}\n\n"),
        format!("{digits}\r\n\n"),
        format!("{digits}\n\r"),
        format!("{digits} \n"),
        format!(" {digits}\n"),
        format!("\n{digits}"),
        format!("{digits}0\n"),
        format!("{digits}00\n"),
        format!("{}\n", &digits[1..]),
        format!("{}\n", &digits[2..]),
        format!("{}\n", digits.to_uppercase()),
        format!("0x{}\n", &digits[2..]),
        format!("{}g\n", &digits[1..]),
        format!("{}/{}\n", &digits[..64], &digits[65..]),
        format!("{}:{}\n", &digits[..64], &digits[65..]),
        format!("{}`{}\n", &digits[..64], &digits[65..]),
        format!("{}\u{e9}{}\n", &digits[..64], &digits[66..]),
        "pub const X: u8 = 0;\n".to_string(),
    ];
    for text in bad {
        let e = parse_expected(&text).unwrap_err();
        assert!(
            e.contains(UNHASHED_MODULE_FILE) && e.contains("128 lowercase hex"),
            "{text:?}: {e}"
        );
    }
}

#[test]
fn the_generated_file() {
    let table = build_table(&boundary()).unwrap();
    let toolchain = Toolchain {
        rustc: "rustc 1.0.0 (abc 2015-05-15)".to_string(),
        host: "h".to_string(),
        target: "t".to_string(),
        opt_level: "3".to_string(),
        profile: "release".to_string(),
        features: vec!["default".to_string(), "std".to_string()],
        fips_integrity: true,
        fips_validated: false,
        fips_corrupt_kat: vec!["aes".to_string()],
        target_features: vec!["fxsr".to_string(), "sse2".to_string()],
        rustflags: vec!["--cfg".to_string(), "a b\"c".to_string()],
        crate_features: vec![
            ("bouncycastle-digest".to_string(), vec!["fips".to_string()]),
            ("bouncycastle-ec".to_string(), vec![]),
        ],
    };
    let s = render(&table, &toolchain);
    assert!(
        s.contains(&format!("// Module HMAC, derived from TABLE: {}\n", hex(&module_hmac(&table))))
    );
    assert!(s.contains("pub(crate) const TABLE: [ModuleTableEntry; 15] = [\n"));
    assert!(s.contains("        package: \"bouncycastle-core\",\n        hmac: [\n            0x"));
    let first = &table[0].1;
    let line = first[..8].iter().map(|b| format!("0x{b:02x},")).collect::<Vec<_>>().join(" ");
    assert!(s.contains(&format!("            {line}\n")), "{s}");
    assert!(s.contains(
        "pub(crate) const TOOLCHAIN: ToolchainRecord = ToolchainRecord {\n    rustc: \"rustc 1.0.0 \
         (abc 2015-05-15)\",\n    host: \"h\",\n    target: \"t\",\n    opt_level: \"3\",\n    \
         profile: \"release\",\n    features: &[\"default\", \"std\"],\n    \
         fips_integrity: true,\n    fips_validated: false,\n    \
         fips_corrupt_kat: &[\"aes\"],\n    target_features: &[\"fxsr\", \"sse2\"],\n    \
         rustflags: &[\"--cfg\", \"a b\\\"c\"],\n    crate_features: &[\n        CrateFeatures { package: \"bouncycastle-digest\", features: \
         &[\"fips\"] },\n        CrateFeatures { package: \"bouncycastle-ec\", features: &[] \
         },\n    ],\n};\n"
    ), "{s}");
    assert_eq!(s.matches("ModuleTableEntry {").count(), 15);
    assert!(s.contains(
        "pub(crate) const EXTERNAL: [ExternalCrate; 4] = [\n    ExternalCrate {\n        package: \
         \"cfg-if\",\n        version: \"1.0.5\",\n        checksum: [\n            0x4e, 0x76, \
         0x48, 0x17, 0x5b, 0x45, 0xa9, 0xa4,\n"
    ), "{s}");
    assert_eq!(s.matches("ExternalCrate {").count(), 4);
    assert_eq!(s.matches("0x").count(), 15 * HMAC_LEN + 4 * CHECKSUM_LEN);
}

#[test]
fn rustflags_as_cargo_encodes_them() {
    assert_eq!(parse_encoded_rustflags(""), Vec::<String>::new());
    assert_eq!(parse_encoded_rustflags("-Copt-level=1"), vec!["-Copt-level=1"]);
    assert_eq!(
        parse_encoded_rustflags("--cfg\x1fbouncycastle_fips_integrity\x1f-C\x1flink-arg=a b"),
        vec!["--cfg", "bouncycastle_fips_integrity", "-C", "link-arg=a b"]
    );
    // An empty flag between two separators is a flag.
    assert_eq!(parse_encoded_rustflags("a\x1f\x1fb"), vec!["a", "", "b"]);
}

#[test]
fn features_as_the_build_scripts_write_them() {
    assert_eq!(parse_features(""), Vec::<String>::new());
    assert_eq!(parse_features("sm2"), vec!["sm2"]);
    assert_eq!(parse_features("std,default,fips"), vec!["default", "fips", "std"]);
    assert_eq!(parse_features("a,,b,"), vec!["a", "b"]);
}

#[test]
fn manifests_in_the_workspace_form() {
    let m = parse_manifest(
        r#"
[package]
name = "bouncycastle-rng"   # a comment
links = "bouncycastle_rng"
version.workspace = true

[features]
fips = ["bouncycastle-core/fips"]

[dependencies]
bouncycastle-core.workspace = true
"bouncycastle-sha2" = { workspace = true, features = [
    "a", # package = "not a rename, a comment"
] }
getrandom = "0.4.0-rc.1"

[target.'cfg(target_os = "linux")'.dependencies]
bouncycastle-utils = { path = "../utils", features = ["x = y"] }

[dev-dependencies]
bouncycastle-modexp.workspace = true

[build-dependencies]
cc = "1"

[[bench]]
name = "not-a-package"
"#,
    )
    .unwrap();
    assert_eq!(
        m,
        Manifest {
            name: "bouncycastle-rng".to_string(),
            links: Some("bouncycastle_rng".to_string()),
            normal_deps: [
                "bouncycastle-core", "bouncycastle-sha2", "getrandom", "bouncycastle-utils"
            ]
            .map(String::from)
            .to_vec(),
            requirements: vec![("getrandom".to_string(), "0.4.0-rc.1".to_string())],
        }
    );
}

#[test]
fn manifests_in_the_packaged_form() {
    // What `cargo package` writes: one table per dependency.
    let m = parse_manifest(
        "[package]\nedition = \"2024\"\nname = \"bouncycastle-aes\"\nlinks = 'bouncycastle_aes'\n\n\
         [dependencies.bouncycastle-cipher]\nversion = \"0.1.4\"\n\n\
         [target.\"cfg(unix)\".dependencies.bouncycastle-core]\nversion = \"0.1.4\"\n\n\
         [dev-dependencies.bouncycastle-modexp]\nversion = \"0.1.4\"\n",
    )
    .unwrap();
    assert_eq!(m.name, "bouncycastle-aes");
    assert_eq!(m.links.as_deref(), Some("bouncycastle_aes"));
    assert_eq!(m.normal_deps, ["bouncycastle-cipher", "bouncycastle-core"]);
    let req = |d: &str| (d.to_string(), "0.1.4".to_string());
    assert_eq!(m.requirements, [req("bouncycastle-cipher"), req("bouncycastle-core")]);
}

#[test]
fn version_requirements_in_every_form() {
    let m = parse_manifest(
        "[package]\nname = \"x\"\nversion = \"9\"\n[dependencies]\na = \"=1.0\"\n\
         b = { version = '2', features = [\"c, version = 3\"] }\nc.version = \"4\"\n\
         d = { path = \"p\" }\ne.workspace = true\n[target.'cfg(any())'.dependencies]\nf = \"5\"\n\
         [dev-dependencies]\ng = \"6\"\n\
         [dependencies.h]\noptional = true\nversion = \"7\"\nfeatures = [\"std\"]\n",
    )
    .unwrap();
    let reqs: Vec<(&str, &str)> =
        m.requirements.iter().map(|(d, r)| (d.as_str(), r.as_str())).collect();
    assert_eq!(reqs, [("a", "=1.0"), ("b", "2"), ("c", "4"), ("f", "5"), ("h", "7")]);
    assert_eq!(m.normal_deps, ["a", "b", "c", "d", "e", "f", "h"]);
}

#[test]
fn manifests_it_cannot_read_are_refused() {
    assert_eq!(parse_manifest("[package]\nlinks = \"x\"\n").unwrap_err(), "no [package] name");
    assert_eq!(parse_manifest("[lib]\nname = \"x\"\n").unwrap_err(), "no [package] name");
    let rename = "renamed dependencies are not supported";
    for text in [
        "[package]\nname = \"x\"\n[dependencies]\ny = { package = \"z\", path = \"..\" }\n",
        "[package]\nname = \"x\"\n[dependencies]\ny.package = \"z\"\n",
        "[package]\nname = \"x\"\n[dependencies.y]\npackage = \"z\"\n",
        "[package]\nname = \"x\"\n[dependencies]\ny = { features = [\n\"a\"], package = \"z\" }\n",
    ] {
        let e = parse_manifest(text).unwrap_err();
        assert!(e.ends_with(rename), "{text}: {e}");
    }
    assert_eq!(
        parse_manifest("[package]\nname = \"x\"\ndescription = \"\"\"\nmulti\n\"\"\"\n")
            .unwrap_err(),
        "line 3: multi-line strings are not supported"
    );
    assert_eq!(
        parse_manifest("[package\nname = \"x\"\n").unwrap_err(),
        "line 1: unterminated table header"
    );
    // `package` as an ordinary word, or in a string, is no rename.
    let m = parse_manifest(
        "[package]\nname = \"x\"\n[dependencies]\ny = { path = \"../package\", features = [\"package = 1\"] }\n",
    )
    .unwrap();
    assert_eq!(m.normal_deps, ["y"]);
}

#[test]
fn strings_hide_syntax() {
    // A `#` in a string is no comment, also after an escaped quote.
    assert_eq!(parse_manifest("[package]\nname = \"x#y\"\n").unwrap().name, "x#y");
    assert_eq!(parse_manifest("[package]\nname = 'x#y'\n").unwrap().name, "x#y");
    assert_eq!(parse_manifest("[package]\nname = \"a\\\"#b\"\n").unwrap().name, "a\\\"#b");
    // Nor is a `package = ` key in a string, whatever surrounds it.
    for value in [r#"["x, package = 1"]"#, r#"["a\", package = 1"]"#, r#"['x, package = 1']"#] {
        let text =
            format!("[package]\nname = \"x\"\n[dependencies]\ny = {{ features = {value} }}\n");
        assert_eq!(parse_manifest(&text).unwrap().normal_deps, ["y"], "{value}");
    }
}

#[test]
fn a_multi_line_value_is_read_to_its_end() {
    // The array closes on a line that also has an `=`, which must not be read as a new key.
    let m = parse_manifest(
        "[package]\nname = \"x\"\n[dependencies]\ny = { features = [\n\"a\",\n], path = \"p\" }\nz = \"1\"\n",
    )
    .unwrap();
    assert_eq!(m.normal_deps, ["y", "z"]);
}

/// The fault-induction cfg as Cargo hands it to the build script: unset is no algorithm, a
/// value must name a known-answer test, and the flag with no value is refused, since it would
/// corrupt nothing.
#[test]
fn the_corrupt_kat_cfg_names_known_answer_tests_only() {
    assert_eq!(parse_corrupt_kat(None), Ok(vec![]));
    for name in CORRUPTIBLE_KATS {
        assert_eq!(parse_corrupt_kat(Some(name)), Ok(vec![name.to_string()]));
    }
    assert_eq!(
        parse_corrupt_kat(Some("ecdsa,aes")),
        Ok(vec!["ecdsa".to_string(), "aes".to_string()])
    );
    for bad in ["", "sha-256", "SHA256", "aes,", "aes,nothing", "on"] {
        let e = parse_corrupt_kat(Some(bad)).expect_err(bad);
        assert!(e.contains("bouncycastle_fips_corrupt_kat") && e.contains("\"sha256\""), "{e}");
    }
    assert_eq!(
        CORRUPTIBLE_KATS,
        [
            "sha256", "sha512", "aes", "pbkdf2", "kbkdf", "hash_drbg", "hmac_drbg", "ctr_drbg",
            "ecdsa", "ed25519", "ed448", "rsa", "slhdsa", "lms", "mlkem", "mlkem_lowmemory",
            "mldsa", "mldsa_lowmemory"
        ]
    );
}
