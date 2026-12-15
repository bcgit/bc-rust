//! The search behind the test-data loaders, driven through `locate` with a given variable value
//! and start directory, so that nothing here changes the process's environment or working
//! directory.

use bouncycastle_core_test_framework::test_data_loaders::{
    TestDataRepo, locate, not_found_message,
};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// A directory under the system's temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "bc-test-data-discovery-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        // Canonical, so that a symlinked temporary directory (macOS's /var) compares equal.
        Self(dir.canonicalize().unwrap())
    }

    /// Creates `rel` (and its parents) below the scratch directory and returns its path.
    fn dir(&self, rel: &str) -> PathBuf {
        let d = self.0.join(rel);
        fs::create_dir_all(&d).unwrap();
        d
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BC: TestDataRepo = TestDataRepo::BcTestData;
const WP: TestDataRepo = TestDataRepo::Wycheproof;

/// The search with the variable unset, going no higher than the scratch directory, so that a clone
/// above the system's temporary directory (`/bc-test-data` on a runner, `/tmp/bc-test-data` for
/// `cargo mutants`) cannot be what a test finds.
fn unset(s: &Scratch, repo: TestDataRepo, start: &Path) -> Option<PathBuf> {
    locate(repo, None, start, Some(&s.0))
}

#[test]
fn variable_naming_the_repository_is_used() {
    let s = Scratch::new();
    let data = s.dir("elsewhere/data");
    s.dir("elsewhere/data/crypto/cavp");
    let wp = s.dir("elsewhere/wp");
    s.dir("elsewhere/wp/testvectors_v1");
    // A repository the search would find is not consulted when the variable is set.
    s.dir("repo/bc-test-data/crypto/cavp");
    let start = s.dir("repo/crate");

    assert_eq!(locate(BC, Some(data.as_os_str()), &start, Some(&s.0)), Some(data));
    assert_eq!(locate(WP, Some(wp.as_os_str()), &start, Some(&s.0)), Some(wp));
}

#[test]
fn relative_variable_is_taken_from_the_start_directory() {
    let s = Scratch::new();
    s.dir("bc-test-data/crypto/cavp");
    let start = s.dir("repo/crate");
    assert_eq!(
        locate(BC, Some(OsStr::new("../../bc-test-data")), &start, Some(&s.0)),
        Some(start.join("../../bc-test-data"))
    );
}

#[test]
#[should_panic(expected = "BC_TEST_DATA_DIR=")]
fn variable_naming_a_missing_directory_panics() {
    let s = Scratch::new();
    s.dir("bc-test-data/crypto/cavp");
    let start = s.dir("repo");
    locate(BC, Some(s.0.join("no-such-dir").as_os_str()), &start, Some(&s.0));
}

#[test]
#[should_panic(expected = "has no crypto/cavp/ directory")]
fn variable_naming_this_repository_panics() {
    let s = Scratch::new();
    let bc_rust = s.dir("bc-rust");
    s.dir("bc-rust/crypto/digest");
    locate(BC, Some(bc_rust.as_os_str()), &bc_rust, Some(&s.0));
}

#[test]
#[should_panic(expected = "BC_WYCHEPROOF_DIR=")]
fn variable_naming_the_vectors_directory_rather_than_the_checkout_panics() {
    let s = Scratch::new();
    let vectors = s.dir("wycheproof/testvectors_v1");
    let start = s.dir("repo");
    locate(WP, Some(vectors.as_os_str()), &start, Some(&s.0));
}

#[test]
fn empty_variable_counts_as_unset() {
    let s = Scratch::new();
    let found = s.dir("bc-test-data");
    s.dir("bc-test-data/crypto/cavp");
    let start = s.dir("repo");
    assert_eq!(locate(BC, Some(OsStr::new("")), &start, Some(&s.0)), Some(found));
}

#[test]
fn search_finds_the_repository_in_the_start_directory() {
    let s = Scratch::new();
    let found = s.dir("bc-test-data");
    s.dir("bc-test-data/crypto/cavp");
    assert_eq!(unset(&s, BC, &s.0), Some(found));
}

#[test]
fn search_finds_the_repository_one_level_up() {
    let s = Scratch::new();
    let found = s.dir("wycheproof");
    s.dir("wycheproof/testvectors_v1");
    let start = s.dir("bc-rust");
    assert_eq!(unset(&s, WP, &start), Some(found));
}

#[test]
fn search_finds_the_repository_several_levels_up() {
    let s = Scratch::new();
    let found = s.dir("bc-test-data");
    s.dir("bc-test-data/crypto/cavp");
    let start = s.dir("work/bc-rust/crypto/digest");
    assert_eq!(unset(&s, BC, &start), Some(found));
}

#[test]
fn search_takes_the_nearest_repository() {
    let s = Scratch::new();
    s.dir("bc-test-data/crypto/cavp");
    let near = s.dir("work/bc-test-data");
    s.dir("work/bc-test-data/crypto/cavp");
    let start = s.dir("work/bc-rust/crypto/digest");
    assert_eq!(unset(&s, BC, &start), Some(near));
}

#[test]
fn search_passes_over_a_directory_of_the_right_name_but_the_wrong_shape() {
    let s = Scratch::new();
    let higher = s.dir("bc-test-data");
    s.dir("bc-test-data/crypto/cavp");
    s.dir("work/bc-test-data/not-crypto");
    s.dir("work/wycheproof");
    let wp = s.dir("wycheproof");
    s.dir("wycheproof/testvectors_v1");
    let start = s.dir("work/bc-rust");
    assert_eq!(unset(&s, BC, &start), Some(higher));
    assert_eq!(unset(&s, WP, &start), Some(wp));
}

#[test]
fn search_passes_over_a_checkout_of_this_repository_named_bc_test_data() {
    let s = Scratch::new();
    let start = s.dir("work/bc-test-data/crypto/digest");
    assert_eq!(unset(&s, BC, &start), None);
}

#[test]
fn search_finds_nothing() {
    let s = Scratch::new();
    s.dir("bc-test-data");
    let start = s.dir("work/bc-rust");
    assert_eq!(unset(&s, BC, &start), None);
    assert_eq!(unset(&s, WP, &start), None);
}

#[test]
fn search_reaches_the_ceiling_and_stops_there() {
    let s = Scratch::new();
    let at_ceiling = s.dir("top/bc-test-data");
    s.dir("top/bc-test-data/crypto/cavp");
    s.dir("wycheproof/testvectors_v1");
    let ceiling = s.dir("top");
    let start = s.dir("top/work/bc-rust");
    assert_eq!(locate(BC, None, &start, Some(&ceiling)), Some(at_ceiling));
    assert_eq!(locate(WP, None, &start, Some(&ceiling)), None);
    assert_eq!(locate(WP, None, &start, Some(&s.0)), Some(s.0.join("wycheproof")));
}

#[test]
fn not_found_message_names_the_repository_its_variable_and_the_start() {
    let start = Path::new("/work/bc-rust/crypto/digest");
    let bc = not_found_message(BC, start);
    for part in [
        "bc-test-data not found",
        "BC_TEST_DATA_DIR",
        "/work/bc-rust/crypto/digest",
        "crypto/cavp/",
    ] {
        assert!(bc.contains(part), "{bc:?} lacks {part:?}");
    }
    let wp = not_found_message(WP, start);
    for part in [
        "wycheproof not found",
        "BC_WYCHEPROOF_DIR",
        "/work/bc-rust/crypto/digest",
        "testvectors_v1/",
    ] {
        assert!(wp.contains(part), "{wp:?} lacks {part:?}");
    }
}

#[test]
fn a_wycheproof_file_holds_the_number_of_tests_it_declares() {
    use bouncycastle_core_test_framework::test_data_loaders::{Value, holds_its_number_of_tests};
    let file = |text: &str| -> Value { serde_json::from_str(text).unwrap() };
    let refused = |text: &str| {
        let doc = file(text);
        std::panic::catch_unwind(|| holds_its_number_of_tests(&doc, "a_test.json")).is_err()
    };
    let whole = r#"{"numberOfTests": 3, "testGroups": [{"tests": [{}, {}]}, {"tests": [{}]}]}"#;
    holds_its_number_of_tests(&file(whole), "a_test.json");
    // A group lost, a case lost, a case too many, and no groups at all.
    assert!(refused(r#"{"numberOfTests": 3, "testGroups": [{"tests": [{}, {}]}]}"#));
    assert!(refused(r#"{"numberOfTests": 3, "testGroups": [{"tests": [{}]}, {"tests": [{}]}]}"#));
    assert!(refused(r#"{"numberOfTests": 2, "testGroups": [{"tests": [{}, {}, {}]}]}"#));
    assert!(refused(r#"{"numberOfTests": 3}"#));
    assert!(refused(r#"{"numberOfTests": 0, "testGroups": []}"#));
}
