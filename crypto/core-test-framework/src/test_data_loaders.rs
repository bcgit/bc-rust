//! Loaders for the external test-vector repositories.
//!
//! Vector suites read from two repositories that are not vendored:
//! [bc-test-data](https://github.com/bcgit/bc-test-data) and
//! [Wycheproof](https://github.com/C2SP/wycheproof). Each is found, separately and once per test
//! binary, by the first of these that applies:
//!
//! 1. Its environment variable, `BC_TEST_DATA_DIR` for bc-test-data and `BC_WYCHEPROOF_DIR` for
//!    the Wycheproof checkout (the directory holding `testvectors_v1`), when set and not empty. A
//!    relative path is taken from each test binary's working directory, which is its package's,
//!    so give an absolute one. If the path is not the repository the loader panics, naming the
//!    variable, rather than searching on: a mistyped path fails instead of skipping every suite.
//! 2. A directory named `bc-test-data` or `wycheproof` in the working directory or in one of its
//!    ancestors, the nearest first. One that lacks the repository's `crypto/cavp/` or
//!    `testvectors_v1/` is passed over.
//!
//! `cargo test` runs each test binary in its package's directory, so the search finds a clone
//! beside this repository, as the earlier fixed paths did, and also one further up. Under
//! `cargo mutants`, which copies the tree into `/tmp`, it finds `/tmp/bc-test-data` and
//! `/tmp/wycheproof`, or what the variables name.
//!
//! A repository that is not found fails the test that asks for it, with a message naming the
//! repository, its variable and the directory the search started from: no vector suite passes
//! without having read its vectors. Running the vector suites therefore needs both repositories
//! cloned beside this one (or above it), or the two variables set. A file missing from a found
//! repository fails the same way, and so does a suite that reads fewer vectors from a file than
//! the file is known to hold ([`wycheproof_number_of_tests`] gives a Wycheproof file's own
//! count). bc-test-data's copies of some Wycheproof files are not read: they are not all at the
//! pinned commit.
//! [`bc_test_data_root`] and [`wycheproof_root`] give the resolved directories to suites that read
//! them by their own paths. Each directory, once found, is written to standard error, past the
//! test harness's capture, so that a run says which directories it read.

use bouncycastle_core::hex;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The parsed form of a vector file, re-exported so that suites need no `serde_json` dependency
/// of their own.
pub use serde_json::Value;

static START: OnceLock<PathBuf> = OnceLock::new();
static BC_TEST_DATA: OnceLock<Option<PathBuf>> = OnceLock::new();
static WYCHEPROOF: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Where Wycheproof keeps the vector files, below its checkout.
const WYCHEPROOF_VECTORS_DIR: &str = "testvectors_v1";

/// One of the two vector repositories, with how it is named and recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestDataRepo {
    /// bc-test-data, recognised by its `crypto/cavp/` directory.
    BcTestData,
    /// The Wycheproof checkout, recognised by its `testvectors_v1/` directory.
    Wycheproof,
}

impl TestDataRepo {
    /// The environment variable that names the repository's directory.
    pub const fn variable(self) -> &'static str {
        match self {
            Self::BcTestData => "BC_TEST_DATA_DIR",
            Self::Wycheproof => "BC_WYCHEPROOF_DIR",
        }
    }

    /// The directory name the search looks for.
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::BcTestData => "bc-test-data",
            Self::Wycheproof => "wycheproof",
        }
    }

    /// The subdirectory that a directory must contain to be the repository.
    const fn marker(self) -> &'static str {
        match self {
            // Not `crypto/` alone, which this repository has too.
            Self::BcTestData => "crypto/cavp",
            Self::Wycheproof => WYCHEPROOF_VECTORS_DIR,
        }
    }

    fn holds_repo(self, dir: &Path) -> bool {
        dir.join(self.marker()).is_dir()
    }
}

/// Finds `repo` from a value of its variable and a directory to search up from, as the loaders do
/// with the process's environment and working directory (see the module docs). The search goes no
/// higher than `ceiling`, which is itself searched; the loaders pass `None`, searching to the root.
///
/// Panics if `variable` is set, not empty, and not the repository. Returns `None` if `variable`
/// is unset or empty and the search finds nothing.
pub fn locate(
    repo: TestDataRepo,
    variable: Option<&OsStr>,
    start: &Path,
    ceiling: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(value) = variable.filter(|v| !v.is_empty()) {
        let dir = start.join(value);
        assert!(
            repo.holds_repo(&dir),
            "{}={} is not {}: {} has no {}/ directory",
            repo.variable(),
            Path::new(value).display(),
            repo.dir_name(),
            dir.display(),
            repo.marker(),
        );
        return Some(dir);
    }
    for dir in start.ancestors() {
        let candidate = dir.join(repo.dir_name());
        if repo.holds_repo(&candidate) {
            return Some(candidate);
        }
        if Some(dir) == ceiling {
            break;
        }
    }
    None
}

/// The failure message for `repo` not found by a search from `start` with its variable unset.
pub fn not_found_message(repo: TestDataRepo, start: &Path) -> String {
    format!(
        "{name} not found: {var} is not set, and there is no {name} directory with a \
         {marker}/ in {} or above it; clone {name} beside this repository or set {var} (see \
         Testing in README.md)",
        start.display(),
        name = repo.dir_name(),
        var = repo.variable(),
        marker = repo.marker(),
    )
}

/// The bc-test-data directory this process reads. See the module docs for the order.
///
/// Panics if bc-test-data is not found, or if `BC_TEST_DATA_DIR` is set and is not bc-test-data;
/// every call does, so each test that needs it fails.
pub fn bc_test_data_root() -> &'static Path {
    resolve(&BC_TEST_DATA, TestDataRepo::BcTestData)
        .unwrap_or_else(|| panic!("{}", not_found_message(TestDataRepo::BcTestData, start())))
}

/// The Wycheproof checkout this process reads (the directory holding `testvectors_v1`). See the
/// module docs for the order.
///
/// Panics if Wycheproof is not found, or if `BC_WYCHEPROOF_DIR` is set and is not a Wycheproof
/// checkout; every call does, so each test that needs it fails.
pub fn wycheproof_root() -> &'static Path {
    resolve(&WYCHEPROOF, TestDataRepo::Wycheproof)
        .unwrap_or_else(|| panic!("{}", not_found_message(TestDataRepo::Wycheproof, start())))
}

fn start() -> &'static Path {
    START.get_or_init(|| {
        std::env::current_dir()
            .unwrap_or_else(|e| panic!("the working directory is unreadable: {e}"))
    })
}

fn resolve(cell: &'static OnceLock<Option<PathBuf>>, repo: TestDataRepo) -> Option<&'static Path> {
    cell.get_or_init(|| {
        let variable = std::env::var_os(repo.variable());
        let found = locate(repo, variable.as_deref(), start(), None);
        if let Some(dir) = &found {
            // To the stream itself: `eprintln!` would be captured with the first test's output.
            // The harness may be part-way through a line of its own.
            let _ =
                writeln!(std::io::stderr(), "\n{} found at: {}", repo.dir_name(), dir.display());
        }
        found
    })
    .as_deref()
}

/// Returns the contents of `<bc-test-data>/<dir>/<filename>`.
///
/// Panics if the file cannot be read, or as [`bc_test_data_root`] does.
pub fn bc_test_data(dir: &str, filename: &str) -> String {
    read("bc-test-data", &bc_test_data_root().join(dir).join(filename))
}

/// Returns the contents of `<wycheproof>/testvectors_v1/<filename>`.
///
/// Panics if the file cannot be read, is not valid JSON or does not hold the `numberOfTests` it
/// declares, or as [`wycheproof_root`] does.
pub fn wycheproof(filename: &str) -> String {
    wycheproof_checked(filename).0
}

/// The contents of a Wycheproof file and their JSON, checked to hold its `numberOfTests`.
fn wycheproof_checked(filename: &str) -> (String, Value) {
    let contents =
        read("wycheproof", &wycheproof_root().join(WYCHEPROOF_VECTORS_DIR).join(filename));
    let doc = parse(&contents, filename);
    holds_its_number_of_tests(&doc, filename);
    (contents, doc)
}

/// Checks that the test groups of a Wycheproof file hold the `numberOfTests` it declares, so
/// that a file which has lost groups or cases fails whichever of them a suite goes on to run.
///
/// Panics, naming `filename`, if they do not, or if there are no test groups.
pub fn holds_its_number_of_tests(doc: &Value, filename: &str) {
    let declared = wycheproof_number_of_tests(doc, filename);
    let groups = doc.get("testGroups").and_then(Value::as_array);
    let held: usize = groups
        .unwrap_or_else(|| panic!("{filename} has no testGroups"))
        .iter()
        .map(|group| group.get("tests").and_then(Value::as_array).map_or(0, Vec::len))
        .sum();
    assert_eq!(held, declared, "{filename}: the cases it holds and its numberOfTests");
}

/// [`bc_test_data`], parsed as JSON.
///
/// Panics if the file is not valid JSON.
pub fn bc_test_data_json(dir: &str, filename: &str) -> Value {
    parse(&bc_test_data(dir, filename), filename)
}

/// [`wycheproof`], parsed as JSON.
///
/// Panics if the file is not valid JSON.
pub fn wycheproof_json(filename: &str) -> Value {
    wycheproof_checked(filename).1
}

/// The `numberOfTests` a Wycheproof file declares, for a suite to compare with the number of
/// cases it ran.
///
/// Panics, naming `filename`, if the field is missing or zero.
pub fn wycheproof_number_of_tests(doc: &Value, filename: &str) -> usize {
    let n = doc
        .get("numberOfTests")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{filename} has no numberOfTests"));
    assert!(n > 0, "{filename} declares no tests");
    usize::try_from(n).expect("numberOfTests fits in usize")
}

/// The hex-encoded `field` of one test case, decoded; a missing field or bad hex names the case.
pub fn hex_field(case: &Value, field: &str, tc_id: u64) -> Vec<u8> {
    let s = case
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("tcId {tc_id}: missing field {field}"));
    hex::decode(s).unwrap_or_else(|_| panic!("tcId {tc_id}: bad hex in {field}"))
}

fn parse(contents: &str, filename: &str) -> Value {
    serde_json::from_str(contents).unwrap_or_else(|e| panic!("{filename} is not valid JSON: {e}"))
}

fn read(repo: &str, path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{repo} is present but {} is unreadable: {e}", path.display()))
}
