//! Which files of a crate the source pin hashes ([`is_hashed_source`]): on disk, through
//! [`read_crate`] and through the independent `dev_scripts/fips_module_hmac.py`, which must agree.
//! A stray file under `src/` (an editor's swap, backup or lock file, a merge's `.orig`, notes)
//! changes no row; a new `.rs` file does; a source that compiles in a file or an environment
//! value from outside the pin is refused by both, outside test-only code, and so is a manifest
//! that puts the library, the build script or a target outside the hashed files. In the
//! module's own crate a stray file under `src/` is refused by both. The one file compiled into
//! the module that no row hashes is `expected_module_hmac.hex`, beside `bouncycastle-digest`'s
//! `Cargo.toml`, which one line of that crate may read in.

use std::fs;
use std::path::{Path, PathBuf};

use bouncycastle_fips_build::{
    GENERATED_TABLE_INCLUDE, GENERATED_TABLE_SOURCE, MODULE_CRATE, UNHASHED_MODULE_FILE,
    UNHASHED_MODULE_FILE_CRATE, UNHASHED_MODULE_INCLUDE, UNHASHED_MODULE_INCLUDE_SOURCE,
    crate_hmac, hex, is_hashed_source, read_crate,
};

mod common;
use common::{PACKAGE, plain_manifest, run_script};

/// A fresh fixture crate for the test `name`.
fn fixture(name: &str) -> PathBuf {
    common::fixture("hashed-files-tests", name, &plain_manifest())
}

/// The row [`read_crate`] and [`crate_hmac`] give the crate in `dir`, as hex.
fn rust_row(dir: &Path) -> String {
    let (_, files) = read_crate(dir).unwrap();
    hex(&crate_hmac(&files))
}

/// The row `dev_scripts/fips_module_hmac.py` gives the crate `package` in `dir`, as hex.
fn script_row(dir: &Path, package: &str) -> String {
    let output = run_script(dir);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let first = stdout.lines().next().unwrap();
    first.strip_prefix(&format!("{package} ")).unwrap_or_else(|| panic!("{stdout}")).to_string()
}

/// Both rows of the fixture crate in `dir`, asserted equal.
fn row(dir: &Path) -> String {
    row_of(dir, PACKAGE)
}

/// Both rows of the crate `package` in `dir`, asserted equal.
fn row_of(dir: &Path, package: &str) -> String {
    let row = rust_row(dir);
    assert_eq!(script_row(dir, package), row, "the script and read_crate disagree");
    row
}

/// Asserts that [`read_crate`] and the script both refuse the crate in `dir`, each naming every
/// one of `lines` (a path, a line number and what the line names) and nothing else.
fn assert_both_refuse(dir: &Path, lines: &[&str]) {
    let rust = read_crate(dir).unwrap_err();
    let output = run_script(dir);
    assert!(!output.status.success(), "the script accepts what read_crate refuses: {rust}");
    let script = String::from_utf8_lossy(&output.stderr);
    for refusal in [rust.as_str(), script.trim_end()] {
        for line in lines {
            assert!(refusal.contains(line), "{line}: {refusal}");
        }
        assert_eq!(refusal.lines().count(), lines.len(), "{refusal}");
    }
}

/// A fresh fixture crate for the test `name` with the package name of the module's own crate,
/// and a lock file that lists it.
fn module_fixture(name: &str) -> PathBuf {
    named_fixture(name, MODULE_CRATE)
}

/// A fresh fixture crate for the test `name` with the package name `package`, and a lock file
/// that lists it.
fn named_fixture(name: &str, package: &str) -> PathBuf {
    let manifest = format!("[package]\nname = \"{package}\"\n");
    let dir = common::fixture("hashed-files-tests", name, &manifest);
    let lock = format!("version = 4\n\n[[package]]\nname = \"{package}\"\nversion = \"0.0.0\"\n");
    fs::write(dir.join("Cargo.lock"), lock).unwrap();
    dir
}

/// The stray files of these tests, relative to a fixture crate.
const STRAYS: [&str; 6] = [
    "src/lib.rs.orig",
    "src/lib.rs~",
    "src/.lib.rs.swp",
    "src/z/.hidden.rs",
    "src/notes.md",
    "src/z/possible_enhancements.md",
];

/// Emacs's lock file, a symlink to a file that does not exist, at `path`.
fn dangling_symlink(path: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink("user@host.1234:0", path).unwrap();
    #[cfg(not(unix))]
    fs::write(path, "stray\n").unwrap();
}

#[test]
fn the_definition() {
    for name in ["lib.rs", "mod.rs", "B.rs", "a.b.rs"] {
        assert!(is_hashed_source(name), "{name}");
    }
    for name in
        ["x.rs.orig", "x.rs~", ".x.rs.swp", ".#x.rs", ".hidden.rs", "notes.md", "x.RS", "rs", "x"]
    {
        assert!(!is_hashed_source(name), "{name}");
    }
}

#[test]
fn stray_files_change_no_row() {
    let dir = fixture("stray");
    let before = row(&dir);
    for stray in STRAYS {
        fs::write(dir.join(stray), "stray\n").unwrap();
    }
    dangling_symlink(&dir.join("src/z/.#mod.rs"));
    assert_eq!(row(&dir), before);
}

/// In the module's own crate the same strays are refused, each by name, by `read_crate` and by
/// the script, and the row is what it was once the file is gone.
#[test]
fn in_the_module_crate_a_stray_file_is_refused() {
    let dir = module_fixture("module-stray");
    let before = row_of(&dir, MODULE_CRATE);
    for stray in STRAYS.into_iter().chain(["src/z/.#mod.rs"]) {
        if stray == "src/z/.#mod.rs" {
            dangling_symlink(&dir.join(stray));
        } else {
            fs::write(dir.join(stray), "stray\n").unwrap();
        }
        let wanted = format!("{stray} is not hashed");
        let e = read_crate(&dir).unwrap_err();
        assert!(e.contains(&wanted) && e.contains(UNHASHED_MODULE_FILE), "{e}");
        let output = run_script(&dir);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stray}");
        assert!(stderr.contains(&wanted) && stderr.contains(UNHASHED_MODULE_FILE), "{stderr}");
        fs::remove_file(dir.join(stray)).unwrap();
        assert_eq!(row_of(&dir, MODULE_CRATE), before, "{stray}");
    }
    // A directory is not a stray, and a hashed file in it is hashed.
    fs::create_dir(dir.join("src/empty")).unwrap();
    assert_eq!(row_of(&dir, MODULE_CRATE), before);
    fs::write(dir.join("src/empty/new.rs"), "").unwrap();
    assert_ne!(row_of(&dir, MODULE_CRATE), before);
}

/// The published module HMAC is beside the `Cargo.toml` of the crate that compares it, outside
/// `src/`, so it is in no row whatever it holds, and one file of that crate, and nothing else,
/// may read it in: `read_crate` and the script agree on each case.
#[test]
fn one_file_of_one_crate_reads_in_the_unhashed_file_and_no_other() {
    assert_eq!(UNHASHED_MODULE_INCLUDE, format!("include_str!(\"../{UNHASHED_MODULE_FILE}\")"));
    assert!(!UNHASHED_MODULE_FILE.contains('/'));
    // One directory under the crate's, so that `..` in the include is the crate's directory.
    assert_eq!(UNHASHED_MODULE_INCLUDE_SOURCE.matches('/').count(), 1);
    assert!(UNHASHED_MODULE_INCLUDE_SOURCE.starts_with("src/"));

    let source = UNHASHED_MODULE_INCLUDE_SOURCE;
    let dir = named_fixture("unhashed-include", UNHASHED_MODULE_FILE_CRATE);
    let line = format!("const E: &str = {UNHASHED_MODULE_INCLUDE};\n");
    fs::write(dir.join(source), format!("mod z;\n{line}")).unwrap();
    let before = row_of(&dir, UNHASHED_MODULE_FILE_CRATE);
    for contents in ["00\n", "anything at all"] {
        fs::write(dir.join(UNHASHED_MODULE_FILE), contents).unwrap();
        assert_eq!(row_of(&dir, UNHASHED_MODULE_FILE_CRATE), before);
    }

    // Any other file, either macro's other use, or a second use on the line is refused.
    for (bad, macro_name) in [
        ("const E: &str = include_str!(\"../other.hex\");\n".to_string(), "include_str!"),
        (
            "const E: &str = include_str!(\"expected_module_hmac.hex\");\n".to_string(),
            "include_str!",
        ),
        (
            format!("const E: &[u8] = include_bytes!(\"../{UNHASHED_MODULE_FILE}\");\n"),
            "include_bytes!",
        ),
        (
            format!("const E: [&str; 2] = [{UNHASHED_MODULE_INCLUDE}, include_str!(\"x\")];\n"),
            "include_str!",
        ),
    ] {
        fs::write(dir.join(source), format!("mod z;\n{bad}")).unwrap();
        assert_both_refuse(&dir, &[&format!("{source}:2: `{macro_name}`")]);
    }

    // Only that file may: from any other the path would not be that file.
    fs::write(dir.join(source), "mod z;\n").unwrap();
    for other in ["src/lib.rs", "src/z/mod.rs"] {
        let kept = fs::read(dir.join(other)).unwrap();
        fs::write(dir.join(other), &line).unwrap();
        assert_both_refuse(&dir, &[&format!("{other}:1: `include_str!`")]);
        fs::write(dir.join(other), kept).unwrap();
    }

    // And only that crate may: not the module's own, nor any other.
    for (other, package) in
        [(module_fixture("module-include"), MODULE_CRATE), (fixture("other-include"), PACKAGE)]
    {
        assert_ne!(package, UNHASHED_MODULE_FILE_CRATE);
        fs::write(other.join(source), format!("mod z;\n{line}")).unwrap();
        assert_both_refuse(&other, &[&format!("{source}:2: `include_str!`")]);
    }
}

#[test]
fn a_new_rust_file_changes_the_row() {
    let dir = fixture("new");
    let before = row(&dir);
    fs::create_dir_all(dir.join("src/z/deeper")).unwrap();
    fs::write(dir.join("src/z/deeper/new.rs"), "").unwrap();
    let after = row(&dir);
    assert_ne!(after, before);
    // And its path is what is hashed, not only its bytes.
    fs::rename(dir.join("src/z/deeper/new.rs"), dir.join("src/z/deeper/other.rs")).unwrap();
    assert_ne!(row(&dir), after);
}

/// A hashed name that cannot be read, a symlink to nothing, is an error in any crate, not a
/// file to skip: skipping is for the names that are not hashed.
#[cfg(unix)]
#[test]
fn a_hashed_name_that_cannot_be_read_is_refused() {
    for dir in [fixture("dangling"), module_fixture("module-dangling")] {
        std::os::unix::fs::symlink("nowhere.rs", dir.join("src/z/gone.rs")).unwrap();
        let e = read_crate(&dir).unwrap_err();
        assert!(e.contains("gone.rs"), "{e}");
        let output = run_script(&dir);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains("missing src/z/gone.rs"), "{stderr}");
    }
}

#[test]
fn a_source_that_includes_a_file_is_refused() {
    let dir = fixture("include");
    fs::write(
        dir.join("src/z/x.rs"),
        "const A: &str = \"\";\nconst T: &str = include_str!(\"t.txt\");\n\
         const B: &[u8] = include_bytes!(\"b.bin\");\n",
    )
    .unwrap();
    assert_both_refuse(&dir, &["src/z/x.rs:2: `include_str!`", "src/z/x.rs:3: `include_bytes!`"]);
    // A file that is not hashed is not read, so it is not refused either.
    fs::rename(dir.join("src/z/x.rs"), dir.join("src/z/x.rs.orig")).unwrap();
    row(&dir);
}

/// Rust source from outside `src/`, and a value of the build's environment, are no more hashed
/// than a file `include_str!` reads.
#[test]
fn a_source_that_includes_rust_or_reads_the_environment_is_refused() {
    let dir = fixture("include-rust");
    fs::write(
        dir.join("src/z/x.rs"),
        "include!(\"../../tests/t.rs\");\n\
         #[path = \"../../tests/m.rs\"]\nmod m;\n\
         mod n {\n    #![path = \"../../tests\"]\n}\n\
         const E: &str = env!(\"BUILD_ID\");\n\
         const O: Option<&str> = option_env!(\"BUILD_ID\");\n\
         #[cfg(feature = \"x\")]\n#[path = \"../../tests/m.rs\"]\nmod o;\n\
         #[cfg(test)]\nfn f() {\n    include!(\"../../tests/t.rs\");\n}\n",
    )
    .unwrap();
    assert_both_refuse(
        &dir,
        &[
            "src/z/x.rs:1: `include!`",
            "src/z/x.rs:2: `path =`",
            "src/z/x.rs:5: `path =`",
            "src/z/x.rs:7: `env!`",
            "src/z/x.rs:8: `option_env!`",
            "src/z/x.rs:10: `path =`",
            "src/z/x.rs:14: `include!`",
        ],
    );
}

/// What is let through: comments, doc examples included; a variable Cargo sets; and test-only
/// code, which is a `#[cfg(test)]` module's body or a `#[cfg(test)]` module's `#[path]`.
#[test]
fn test_only_code_comments_and_cargo_variables_may_name_them() {
    let dir = fixture("include-allowed");
    let allowed = "//! ```\n//! # mod toy { include!(\"../tests/toy.rs\"); }\n//! ```\n\
         // `env!(\"X\")` and `include_str!` in a comment.\n\
         const V: &str = env!(\"CARGO_PKG_VERSION\");\n\
         #[cfg(test)]\n#[path = \"../../tests/common/mod.rs\"]\npub(crate) mod common;\n\
         #[cfg(test)]\npub(in crate::z) mod tests {\n    mod toy {\n        \
         include!(\"../../tests/toy.rs\");\n    }\n    \
         const T: &str = include_str!(\"t.txt\");\n}\n";
    fs::write(dir.join("src/z/x.rs"), allowed).unwrap();
    row(&dir);

    // The test module ends at its closing brace, and an indented one at its own.
    fs::write(dir.join("src/z/x.rs"), format!("{allowed}include!(\"y.rs\");\n")).unwrap();
    assert_both_refuse(&dir, &["src/z/x.rs:16: `include!`"]);
    let nested = "mod a {\n    #[cfg(test)]\n    mod tests {\n        include!(\"t.rs\");\n    \
                  }\n    include!(\"y.rs\");\n}\n";
    fs::write(dir.join("src/z/x.rs"), nested).unwrap();
    assert_both_refuse(&dir, &["src/z/x.rs:6: `include!`"]);

    // `#[cfg(test)]` covers the line after it only, and only at its own indentation.
    for (not_covered, at) in [
        ("#[cfg(test)]\n\n#[path = \"m.rs\"]\nmod m;\n", 3),
        ("#[cfg(test)]\n    #[path = \"m.rs\"]\nmod m;\n", 2),
        ("#[cfg(test)]\nuse a::b;\nmod m {\n    include!(\"t.rs\");\n}\n", 4),
        ("#[cfg(test)]\nmod m;\ninclude!(\"t.rs\");\n", 3),
        ("#[cfg(not(test))]\nmod m {\n    include!(\"t.rs\");\n}\n", 3),
    ] {
        fs::write(dir.join("src/z/x.rs"), not_covered).unwrap();
        let what = if not_covered.contains("#[path") { "path =" } else { "include!" };
        assert_both_refuse(&dir, &[&format!("src/z/x.rs:{at}: `{what}`")]);
    }
}

/// The same macros under another delimiter or with a space, renamed by a `use`, and a `path`
/// inside another attribute, are refused; so are they in `build.rs`, which is hashed too.
#[test]
fn a_renamed_or_redelimited_macro_and_a_path_in_any_attribute_are_refused() {
    let dir = fixture("include-forms");
    fs::write(
        dir.join("src/z/x.rs"),
        "use core::include_str as text;\n\
         const A: &str = text!(\"../../Cargo.toml\");\n\
         use core::include as pull;\n\
         pub use core::{\n    env as e,\n    fmt,\n};\n\
         use core::fmt::Write;\n\
         #[cfg_attr(all(), path = \"../../evil.rs\")]\n\
         mod evil;\n\
         include! { \"y.rs\" }\n\
         include![\"y.rs\"];\n\
         const E: &str = env! { \"BUILD_ID\" };\n\
         const B: &[u8] = include_bytes ! (\"b.bin\");\n\
         #[cfg_attr(\n    all(),\n    path = \"../../evil.rs\"\n)]\n\
         mod evil2;\n\
         fn environment() -> usize {\n    let include = 1;\n    include\n}\n",
    )
    .unwrap();
    assert_both_refuse(
        &dir,
        &[
            "src/z/x.rs:1: `use include_str`",
            "src/z/x.rs:3: `use include`",
            "src/z/x.rs:5: `use env`",
            "src/z/x.rs:9: `path =`",
            "src/z/x.rs:11: `include!`",
            "src/z/x.rs:12: `include!`",
            "src/z/x.rs:13: `env!`",
            "src/z/x.rs:14: `include_bytes!`",
            "src/z/x.rs:17: `path =`",
        ],
    );

    // A raw string for the path, a `use` behind a block comment, the white space rustc knows
    // and Unicode does not, and a mark outside ASCII before a name. A mark after it, on line
    // 11, makes another identifier, and neither refuses that.
    fs::write(
        dir.join("src/z/x.rs"),
        "#[path = r\"../../evil.rs\"]\n\
         mod evil;\n\
         #[cfg_attr(all(), path = r#\"../../evil.rs\"#)]\n\
         mod evil2;\n\
         /* */ use core::include_str as text;\n\
         /* a /* b */ */ /* c */ pub use core::env as e;\n\
         const A: &str = include_str\u{200e}!(\"a\");\n\
         #[path\u{200f}=\u{2028}\"../../evil.rs\"]\n\
         mod evil3;\n\
         const B: &str = \u{301}include_str!(\"a\");\n\
         const C: &str = include_str\u{301}!(\"a\");\n\
         /* use core::include_str as text; */\n\
         fn path() {\n    let path = r;\n    let _ = path;\n}\n",
    )
    .unwrap();
    assert_both_refuse(
        &dir,
        &[
            "src/z/x.rs:1: `path =`",
            "src/z/x.rs:3: `path =`",
            "src/z/x.rs:5: `use include_str`",
            "src/z/x.rs:6: `use env`",
            "src/z/x.rs:7: `include_str!`",
            "src/z/x.rs:8: `path =`",
            "src/z/x.rs:10: `include_str!`",
        ],
    );

    // rustc's white space before `use`, after it and after `pub`, and a block comment between
    // the words of any of the forms. U+001F, on line 11, is white space to Python's `strip`
    // and not to rustc, so that line is no `use`, and neither refuses it.
    fs::write(
        dir.join("src/z/x.rs"),
        "\u{200e}use core::include_str as a;\n\
         use\tcore::include_bytes as b;\n\
         pub\u{200f}use core::env as c;\n\
         pub(crate)\tuse\u{c}core::include as d;\n\
         pub /* c */ use core::env as e;\n\
         #[path /* c */ = \"../x.rs\"]\n\
         mod x;\n\
         #[path = /* a /* b */ */ \"../x.rs\"]\n\
         mod y;\n\
         const A: &str = include_str /* c */ !(\"a\");\n\
         \u{1f}use core::include_str as f;\n",
    )
    .unwrap();
    assert_both_refuse(
        &dir,
        &[
            "src/z/x.rs:1: `use include_str`",
            "src/z/x.rs:2: `use include_bytes`",
            "src/z/x.rs:3: `use env`",
            "src/z/x.rs:4: `use include`",
            "src/z/x.rs:5: `use env`",
            "src/z/x.rs:6: `path =`",
            "src/z/x.rs:8: `path =`",
            "src/z/x.rs:10: `include_str!`",
        ],
    );

    // A `)` in a comment inside a visibility does not end it, and `!=` after a name is a
    // comparison: lines 3 to 6 are accepted by both.
    fs::write(
        dir.join("src/z/x.rs"),
        "pub(in /* ) */ crate) use core::env as e;\n\
         pub(/* ) /* ) */ */ crate /* ) */) /* ) */ use core::include as i;\n\
         struct S {\n    env: u8,\n}\n\
         fn f(a: &S, b: &S, include: u8) -> bool {\n    \
         a.env != b.env && include != 2 && a.env/* c */!= b.env && include!=3\n}\n",
    )
    .unwrap();
    assert_both_refuse(&dir, &["src/z/x.rs:1: `use env`", "src/z/x.rs:2: `use include`"]);

    fs::write(dir.join("src/z/x.rs"), "").unwrap();
    fs::write(dir.join("build.rs"), "fn main() {\n    include!(\"../other/build.rs\");\n}\n")
        .unwrap();
    assert_both_refuse(&dir, &["build.rs:2: `include!`"]);
}

/// A `#[cfg(test)]` and a `mod x {` that are lines of a string literal or of a block comment
/// open no test-only region, so what follows them is still checked; and a test-only module
/// does not end at a `}` inside a string.
#[test]
fn a_test_module_inside_a_string_or_a_comment_covers_nothing() {
    let dir = fixture("include-in-string");
    for (source, at) in [
        ("const S: &str = \"\n#[cfg(test)]\nmod x {\n\";\ninclude!(\"y.rs\");\n", 5),
        ("const S: &str = r#\"\n#[cfg(test)]\nmod x {\n\"#;\ninclude!(\"y.rs\");\n", 5),
        ("/*\n#[cfg(test)]\nmod x {\n*/\ninclude!(\"y.rs\");\n", 5),
        ("/* /* */\n#[cfg(test)]\nmod x {\n*/\ninclude!(\"y.rs\");\n", 5),
        // A quote in a character literal, and a lifetime, open no string.
        (
            "const Q: char = '\"';\nfn f<'a>(x: &'a str) -> &'a str {\n    x\n}\n\
             /*\n#[cfg(test)]\nmod x {\n*/\ninclude!(\"y.rs\");\n",
            9,
        ),
    ] {
        fs::write(dir.join("src/z/x.rs"), source).unwrap();
        assert_both_refuse(&dir, &[&format!("src/z/x.rs:{at}: `include!`")]);
    }
    // In a real test module, a `}` at its indentation inside a string does not end it.
    let covered = "#[cfg(test)]\nmod tests {\n    const S: &str = \"\n}\n\";\n    \
                   include!(\"t.rs\");\n}\n";
    fs::write(dir.join("src/z/x.rs"), covered).unwrap();
    row(&dir);
}

/// The manifest may not put the library, the build script or a target outside the hashed files
/// or the crate directory. The `[[test]]` and `[[bench]]` entries the workspace's crates
/// declare, under the crate's own `tests/` and `benches/`, are accepted.
#[test]
fn a_manifest_that_moves_the_sources_is_refused() {
    let dir = fixture("manifest-paths");
    let accepted = format!(
        "{}build = \"build.rs\"\n\n[lib]\npath = \"src/lib.rs\"\nbench = false\n\n\
         [[test]]\nname = \"modes_cbc_tests\"\npath = \"tests/modes/cbc_tests.rs\"\n\n\
         [[bench]]\nname = \"b\"\nharness = false\n",
        plain_manifest()
    );
    fs::write(dir.join("Cargo.toml"), accepted).unwrap();
    row(&dir);

    for (refused, wanted) in [
        ("build = \"elsewhere/build.rs\"\n", "line 3: `build = elsewhere/build.rs`"),
        ("build = false\n", "line 3: `build = false`"),
        ("\n[lib]\npath = \"elsewhere/lib.rs\"\n", "line 5: `[lib] path = elsewhere/lib.rs`"),
        ("\n[[bin]]\nname = \"b\"\npath = \"../b.rs\"\n", "line 6: `[[bin]] path = ../b.rs`"),
        (
            "\n[[example]]\nname = \"e\"\npath = \"/tmp/e.rs\"\n",
            "line 6: `[[example]] path = /tmp/e.rs`",
        ),
        (
            "\n[[test]]\nname = \"t\"\npath = \"tests/../../t.rs\"\n",
            "line 6: `[[test]] path = tests/../../t.rs`",
        ),
        ("\n[[bench]]\nname = \"b\"\npath = \"../b.rs\"\n", "line 6: `[[bench]] path = ../b.rs`"),
        ("\n[features]\n\n[x]\n", ""),
    ] {
        fs::write(dir.join("Cargo.toml"), format!("{}{refused}", plain_manifest())).unwrap();
        if wanted.is_empty() {
            row(&dir);
        } else {
            assert_both_refuse(&dir, &[wanted]);
        }
    }

    // What is another spelling, to Cargo, of a key or a table that is read: an escape in a
    // key or a table header, and a quoted name in an array header. A line separator is not
    // the end of a line.
    const ESCAPE: &str = "a `\\` in a key or a table header is not supported";
    const QUOTED: &str = "a quoted name in a `[[...]]` header is not supported";
    for (refused, wanted) in [
        ("\"\\u0062uild\" = \"elsewhere/build.rs\"\n", format!("line 3: {ESCAPE}")),
        ("\n[lib]\n\"p\\u0061th\" = \"elsewhere/lib.rs\"\n", format!("line 5: {ESCAPE}")),
        ("\n[\"l\\u0069b\"]\npath = \"elsewhere/lib.rs\"\n", format!("line 4: {ESCAPE}")),
        ("\n[[\"bin\"]]\nname = \"b\"\npath = \"../b.rs\"\n", format!("line 4: {QUOTED}")),
        ("\n[['bin']]\nname = \"b\"\npath = \"../b.rs\"\n", format!("line 4: {QUOTED}")),
        (
            "description = \"a\u{2028}b\"\n\n[lib]\npath = \"elsewhere/lib.rs\"\n",
            "line 6: `[lib] path = elsewhere/lib.rs`".to_string(),
        ),
    ] {
        fs::write(dir.join("Cargo.toml"), format!("{}{refused}", plain_manifest())).unwrap();
        assert_both_refuse(&dir, &[&wanted]);
    }

    // At the top level, before any table: a dotted key, an inline table and an inline array.
    for (refused, wanted) in [
        ("lib.path = \"elsewhere/lib.rs\"\n", "line 1: `[lib] path = elsewhere/lib.rs`"),
        ("lib = { path = \"elsewhere/lib.rs\" }\n", "line 1: `lib` given as an inline table"),
        ("bin = [{ name = \"b\", path = \"../b.rs\" }]\n", "line 1: `bin` given as an inline"),
    ] {
        fs::write(dir.join("Cargo.toml"), format!("{refused}{}", plain_manifest())).unwrap();
        assert_both_refuse(&dir, &[wanted]);
    }
}

/// The module's own crate reads in the table its build script writes, from `src/module_table.rs`
/// and nowhere else, and no other crate does.
#[test]
fn the_module_crate_includes_its_generated_table_and_no_other_file() {
    assert!(GENERATED_TABLE_SOURCE.starts_with("src/"));
    let dir = module_fixture("module-table-include");
    fs::write(dir.join("src/lib.rs"), "mod module_table;\nmod z;\n").unwrap();
    fs::write(dir.join(GENERATED_TABLE_SOURCE), format!("{GENERATED_TABLE_INCLUDE};\n")).unwrap();
    row_of(&dir, MODULE_CRATE);

    let other = "include!(concat!(env!(\"OUT_DIR\"), \"/other.rs\"));\n";
    fs::write(dir.join(GENERATED_TABLE_SOURCE), other).unwrap();
    assert_both_refuse(&dir, &["src/module_table.rs:1: `include!`"]);

    fs::write(dir.join(GENERATED_TABLE_SOURCE), "").unwrap();
    fs::write(dir.join("src/z/mod.rs"), format!("{GENERATED_TABLE_INCLUDE};\n")).unwrap();
    assert_both_refuse(&dir, &["src/z/mod.rs:1: `include!`"]);

    let not_module = fixture("other-table-include");
    fs::create_dir_all(not_module.join("src")).unwrap();
    fs::write(not_module.join(GENERATED_TABLE_SOURCE), format!("{GENERATED_TABLE_INCLUDE};\n"))
        .unwrap();
    assert_both_refuse(&not_module, &["src/module_table.rs:1: `include!`"]);
}
