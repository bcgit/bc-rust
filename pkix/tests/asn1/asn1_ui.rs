//! What the derive macros refuse: each `tests/asn1_ui/<case>.rs` must fail to compile with
//! the errors its `<case>.expected` lists, one to a line:
//!
//! - `error at N: <message>`, an error of the macro's own, whole, at line `N` of the case;
//! - `E0080: <text>`, a failed constant assertion whose message contains the text;
//! - `E0277: <text>`, an unsatisfied trait bound whose message contains the text, or that a
//!   note of the error says was needed for a bound containing it.
//!
//! Every listed error must be reported and every reported error must be listed, however
//! many times the compiler repeats it. Only the macro's own messages are compared whole,
//! so a compiler that words or lays out its own differently changes nothing here.
//!
//! The notes count because compilers differ in which bound they name. Where `A: Decode` fails
//! for want of `B: FixedTag`, rustc's older trait solver reports `A: Decode` as well, and its
//! newer one only `B: FixedTag`, "required for `A` to implement `Decode`".

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One error as the compiler reported it in its short format,
/// `<path>:<line>:<column>: error[<code>]: <message>`.
struct Reported {
    path: String,
    line: String,
    code: String,
    message: String,
}

fn reported(stderr: &str) -> Vec<Reported> {
    let mut all = Vec::new();
    for text in stderr.lines() {
        let Some((place, rest)) = text.split_once(": error") else { continue };
        let mut place = place.rsplitn(3, ':');
        let (Some(_column), Some(line), Some(path)) = (place.next(), place.next(), place.next())
        else {
            // Cargo's own summary lines have no place.
            continue;
        };
        if line.parse::<u32>().is_err() {
            continue;
        }
        let (code, message) = match rest.strip_prefix('[') {
            Some(coded) => coded.split_once("]: ").expect("a code and a message"),
            None => ("", rest.strip_prefix(": ").expect("a message")),
        };
        all.push(Reported {
            path: path.to_owned(),
            line: line.to_owned(),
            code: code.to_owned(),
            message: message.to_owned(),
        });
    }
    all
}

/// The bounds, as `<type>: <trait>`, that the notes of the unsatisfied trait bounds in the
/// compiler's full output say needed the missing ones.
fn needed_by(stderr: &str) -> Vec<String> {
    let mut all = Vec::new();
    let mut unsatisfied = false;
    for text in stderr.lines() {
        if text.starts_with("error") || text.starts_with("warning") {
            unsatisfied = text.starts_with("error[E0277]");
        }
        let Some((_, needed)) = text.split_once("note: required for `") else { continue };
        if let Some((ty, bound)) = needed.split_once("` to implement `")
            && unsatisfied
        {
            all.push(format!("{ty}: {}", bound.trim_end_matches('`')));
        }
    }
    all
}

/// Whether `expected`, a line of a case's list, is `error`.
fn matches(expected: &str, error: &Reported, case: &str) -> bool {
    if let Some(own) = expected.strip_prefix("error at ") {
        let (line, message) = own.split_once(": ").expect("`error at N: message`");
        error.code.is_empty()
            && error.message == message
            && error.line == line
            && error.path.ends_with(&format!("{case}.rs"))
    } else {
        let (code, text) = expected.split_once(": ").expect("`CODE: text`");
        error.code == code && error.message.contains(text)
    }
}

#[test]
fn derive_compile_failures() {
    let pkix = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cases_dir = pkix.join("tests/asn1_ui");
    let mut cases: Vec<String> = std::fs::read_dir(&cases_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "rs"))
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect();
    cases.sort();
    assert!(!cases.is_empty());

    // A package of its own with one binary to a case, built against this crate.
    let project: PathBuf = Path::new(env!("CARGO_TARGET_TMPDIR")).join("asn1_ui");
    std::fs::create_dir_all(&project).unwrap();
    let mut manifest = format!(
        "[package]\nname = \"asn1-ui\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
         [workspace]\n\n[dependencies]\n\
         bouncycastle-pkix = {{ path = {:?} }}\n\
         bouncycastle-pkix-derive = {{ path = {:?} }}\n",
        pkix,
        pkix.join("derive"),
    );
    for case in &cases {
        let source = cases_dir.join(format!("{case}.rs"));
        write!(manifest, "\n[[bin]]\nname = {case:?}\npath = {source:?}\n").unwrap();
    }
    std::fs::write(project.join("Cargo.toml"), manifest).unwrap();
    // The workspace's lock file, where there is one, so that the dependencies are the
    // versions already fetched.
    let lock = pkix.join("../Cargo.lock");
    if lock.exists() {
        std::fs::copy(lock, project.join("Cargo.lock")).unwrap();
    }

    let mut failures = String::new();
    for case in &cases {
        let check = |format: &str| {
            Command::new(env!("CARGO"))
                .args(["check", "--quiet", "--color=never", "--message-format", format])
                .args(["--bin", case])
                .current_dir(&project)
                .env("CARGO_TARGET_DIR", project.join("target"))
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .output()
                .unwrap()
        };
        let output = check("short");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let errors = reported(&stderr);
        let listed = std::fs::read_to_string(cases_dir.join(format!("{case}.expected")))
            .unwrap_or_else(|_| panic!("{case}.expected is missing"));
        let listed: BTreeSet<&str> = listed.lines().filter(|line| !line.is_empty()).collect();
        assert!(!listed.is_empty(), "{case}.expected lists nothing");

        let mut wrong = String::new();
        if output.status.success() {
            writeln!(wrong, "  compiled").unwrap();
        }
        // The short format has no notes, so they take a second check, made only if needed.
        let mut notes: Option<Vec<String>> = None;
        for expected in &listed {
            let found = errors.iter().any(|error| matches(expected, error, case))
                || expected.strip_prefix("E0277: ").is_some_and(|text| {
                    notes
                        .get_or_insert_with(|| {
                            needed_by(&String::from_utf8_lossy(&check("human").stderr))
                        })
                        .iter()
                        .any(|bound| bound.contains(text))
                });
            if !found {
                writeln!(wrong, "  not reported: {expected}").unwrap();
            }
        }
        for error in &errors {
            if !listed.iter().any(|expected| matches(expected, error, case)) {
                let Reported { path, line, code, message } = error;
                writeln!(wrong, "  not listed: {path}:{line}: [{code}] {message}").unwrap();
            }
        }
        if !wrong.is_empty() {
            writeln!(failures, "{case}:\n{wrong}{stderr}").unwrap();
        }
    }
    assert!(failures.is_empty(), "\n{failures}");
}
