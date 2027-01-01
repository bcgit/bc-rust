//! The check that every test file of a crate is built, over crates written for it, and over this
//! crate.

use bouncycastle_core_test_framework::test_files::{
    assert_every_test_file_is_built, unbuilt_test_files,
};
use std::fs;
use std::path::{Path, PathBuf};

const TEST: &str = "#[test]\nfn t() {}\n";

/// A crate of `files` under the system's temporary directory, removed when dropped.
struct Crate(PathBuf);

impl Crate {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!("bc-test-files-{}-{name}", std::process::id()));
        let this = Self(dir);
        this.write("Cargo.toml", "[package]\nname = \"c\"\n");
        for (file, text) in files {
            this.write(file, text);
        }
        this
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.0.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn unbuilt(&self) -> Vec<PathBuf> {
        unbuilt_test_files(&self.0)
    }
}

impl Drop for Crate {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn what_a_program_reaches_is_built() {
    let c = Crate::new(
        "reached",
        &[
            ("tests/alone.rs", "#[path = \"helpers/fips.rs\"]\n#[allow(dead_code)]\nmod fips;\n"),
            ("tests/helpers/fips.rs", TEST),
            (
                "tests/aes/main.rs",
                "//! AES.\n\nmod common;\nmod ecb;\n#[cfg(feature = \"x\")]\nmod gated;\n\
                 #[path = \"cbc_bc-test-data.rs\"]\n#[cfg(all(\n    feature = \"x\",\n))]\n\
                 pub mod cbc_bc_test_data;\n",
            ),
            ("tests/aes/common/mod.rs", "mod inner;\n"),
            ("tests/aes/common/inner.rs", ""),
            ("tests/aes/ecb.rs", "mod vectors;\n"),
            ("tests/aes/ecb/vectors.rs", TEST),
            ("tests/aes/gated.rs", TEST),
            ("tests/aes/cbc_bc-test-data.rs", TEST),
            // Read by a test, not built: no program directory, and no test in it.
            ("tests/ui/refused.rs", "fn main() {}\n"),
        ],
    );
    assert_eq!(c.unbuilt(), Vec::<PathBuf>::new());
    assert_every_test_file_is_built(c.0.to_str().unwrap());
}

#[test]
fn what_no_program_reaches_is_named() {
    let c = Crate::new(
        "unreached",
        &[
            ("tests/aes/main.rs", "mod ecb;\n// mod commented_out;\n"),
            ("tests/aes/ecb.rs", TEST),
            ("tests/aes/commented_out.rs", TEST),
            ("tests/aes/forgotten.rs", "// no test of its own\n"),
            // Beside `ecb.rs`, where its `mod` line would not look.
            ("tests/aes/deep/forgotten.rs", ""),
            ("tests/no_main/forgotten.rs", TEST),
        ],
    );
    let expected = [
        "tests/aes/commented_out.rs",
        "tests/aes/deep/forgotten.rs",
        "tests/aes/forgotten.rs",
        "tests/no_main/forgotten.rs",
    ];
    assert_eq!(c.unbuilt(), expected.map(PathBuf::from));
}

#[test]
#[should_panic(expected = "tests/aes/forgotten.rs")]
fn the_panic_names_the_file() {
    let c = Crate::new("panic", &[("tests/aes/main.rs", ""), ("tests/aes/forgotten.rs", TEST)]);
    assert_every_test_file_is_built(c.0.to_str().unwrap());
}

#[test]
#[should_panic(expected = "autotests")]
fn a_manifest_that_turns_the_search_off_is_refused() {
    let c = Crate::new("autotests", &[("tests/a.rs", TEST)]);
    c.write("Cargo.toml", "[package]\nautotests = false\n");
    c.unbuilt();
}

#[test]
#[should_panic(expected = "where this test was built from")]
fn a_source_tree_that_is_gone_is_a_failure() {
    unbuilt_test_files(Path::new("/nonexistent/crate"));
}

#[test]
fn every_test_file_of_this_crate_is_built() {
    assert_every_test_file_is_built(env!("CARGO_MANIFEST_DIR"));
}
