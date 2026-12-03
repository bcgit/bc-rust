//! Tests for the `tss1-011b` and `tss1-011d` subcommands, driving the built `bc-rust` binary as a
//! subprocess (the harness is the one `aes_cbc_cli_tests.rs` documents): the share files, the
//! hex forms, the refusals and the exit codes, none of which the library API reaches. What the
//! commands compute is cross-checked with `bouncycastle::symmetric::tss1` both ways: the
//! library recombines the CLI's shares, and the CLI recombines the library's.

use bouncycastle::core::hazmat::FixedSeedRNG;
use bouncycastle::core::hex;
use bouncycastle::symmetric::tss1::{TSS1_011B, TSS1_011D};
use std::fs;
use std::io::{ErrorKind, Write};
use std::num::NonZeroU8;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The path to the binary under test, resolved by cargo.
const BC_RUST: &str = env!("CARGO_BIN_EXE_bc-rust");

/// Runs `bc-rust <args...>` in `dir` with `stdin_bytes` on stdin.
fn run(dir: &PathBuf, args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(BC_RUST)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn bc-rust");
    // A command that refuses its arguments exits before reading stdin.
    match child.stdin.take().expect("stdin piped").write_all(stdin_bytes) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
        Err(e) => panic!("failed to write to stdin: {e}"),
    }
    child.wait_with_output().expect("failed to wait for bc-rust")
}

fn run_ok(dir: &PathBuf, args: &[&str], stdin_bytes: &[u8]) -> Vec<u8> {
    let out = run(dir, args, stdin_bytes);
    assert!(
        out.status.success(),
        "expected success from {args:?}, got {:?}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Runs a command expected to fail, with nothing on stdout; returns stderr.
fn run_err(dir: &PathBuf, args: &[&str], stdin_bytes: &[u8]) -> String {
    let out = run(dir, args, stdin_bytes);
    assert!(!out.status.success(), "expected failure from {args:?}");
    assert!(out.stdout.is_empty(), "{args:?} wrote to stdout");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A new, empty directory for one test's files, removed when dropped, by a test that fails too:
/// the files are shares.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "bc-rust-tss1-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for ScratchDir {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

fn t(m: u8) -> NonZeroU8 {
    NonZeroU8::new(m).unwrap()
}

const SECRET: &[u8] = b"a secret, including a trailing newline\n";

#[test]
fn split_shares_recombine_by_the_cli_and_the_library() {
    let dir = ScratchDir::new();
    let files = ["s1", "s2", "s3", "s4", "s5"];
    let mut args = vec!["tss1-011b", "split", "-t", "3"];
    args.extend(files);
    assert!(run_ok(&dir, &args, SECRET).is_empty());

    let shares: Vec<Vec<u8>> = files.iter().map(|f| fs::read(dir.join(f)).unwrap()).collect();
    for (share, id) in shares.iter().zip(1u8..) {
        assert_eq!(share.len(), SECRET.len() + 1);
        assert_eq!(share[0], id);
    }
    let recovered = TSS1_011B::recombine(&[&shares[4], &shares[0], &shares[2]], t(3)).unwrap();
    assert_eq!(&*recovered, SECRET);

    for used in [["s1", "s2", "s3"], ["s5", "s3", "s1"], ["s4", "s2", "s5"]] {
        let mut args = vec!["tss1-011b", "recombine", "-t", "3"];
        args.extend(used);
        assert_eq!(run_ok(&dir, &args, b""), SECRET);
    }
    // Past the threshold, files are not read: here, one that does not exist.
    let args = ["tss1-011b", "recombine", "-t", "3", "s2", "s4", "s5", "nope"];
    assert_eq!(run_ok(&dir, &args, b""), SECRET);
}

#[test]
fn the_cli_recombines_the_librarys_shares() {
    let dir = ScratchDir::new();
    let mut rng = FixedSeedRNG::new([0x31u8, 0x07, 0xC9, 0x5E]);
    let shares = TSS1_011D::split(SECRET, t(2), t(4), &mut rng).unwrap();
    for (share, name) in shares.iter().zip(["a", "b", "c", "d"]) {
        fs::write(dir.join(name), &**share).unwrap();
    }
    assert_eq!(run_ok(&dir, &["tss1-011d", "recombine", "-t", "2", "d", "b"], b""), SECRET);
    // Over the other polynomial these are not shares of the secret.
    assert_ne!(run_ok(&dir, &["tss1-011b", "recombine", "-t", "2", "d", "b"], b""), SECRET);
}

/// SAM TSS v1.0 Section 2.4.2.1's TV011D_1, with the share IDs the section gives separately.
#[test]
fn recombine_reproduces_a_test_vector_from_hex() {
    let dir = ScratchDir::new();
    fs::write(dir.join("split1"), "01 87A740F5F5\n").unwrap();
    fs::write(dir.join("split2"), "\\x02\\x8F\\xFC\\x15\\x6B\\xF7").unwrap();
    let args = ["--hex-input", "tss1-011d", "recombine", "-t", "2", "split2", "split1", "-x"];
    assert_eq!(run_ok(&dir, &args, b""), b"7465737400");
}

#[test]
fn split_in_hex_from_a_hex_secret() {
    let dir = ScratchDir::new();
    let args = ["--hex-input", "tss1-011b", "split", "-t", "2", "-x", "h1", "h2", "h3"];
    run_ok(&dir, &args, hex::encode(SECRET).as_bytes());
    for (name, id) in [("h1", "01"), ("h2", "02"), ("h3", "03")] {
        let text = fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(text.len(), 2 * (SECRET.len() + 1));
        assert!(text.starts_with(id));
    }
    let args = ["--hex-input", "tss1-011b", "recombine", "-t", "2", "h3", "h1"];
    assert_eq!(run_ok(&dir, &args, b""), SECRET);
}

#[test]
fn split_refuses_its_arguments_before_creating_anything() {
    let dir = ScratchDir::new();
    let err = run_err(&dir, &["tss1-011b", "split", "-t", "0", "a", "b"], SECRET);
    assert!(err.contains("threshold must be from 1 to 255"), "{err}");
    let err = run_err(&dir, &["tss1-011b", "split", "-t", "3", "a", "b"], SECRET);
    assert!(err.contains("from 3 (the threshold) to 255 share files; 2 were named"), "{err}");
    let names: Vec<String> = (0..256).map(|i| format!("f{i}")).collect();
    let mut args = vec!["tss1-011b", "split", "-t", "2"];
    args.extend(names.iter().map(String::as_str));
    let err = run_err(&dir, &args, SECRET);
    assert!(err.contains("256 were named"), "{err}");
    let err = run_err(&dir, &["tss1-011b", "split", "-t", "2", "a", "b", "a"], SECRET);
    assert!(err.contains("'a' is named twice"), "{err}");
    assert_eq!(fs::read_dir(&*dir).unwrap().count(), 0);
}

#[test]
fn split_overwrites_no_file_and_leaves_none_behind() {
    let dir = ScratchDir::new();
    fs::write(dir.join("taken"), b"an earlier share").unwrap();
    let err = run_err(&dir, &["tss1-011b", "split", "-t", "2", "new1", "taken", "new2"], SECRET);
    assert!(err.contains("couldn't create the share file 'taken'"), "{err}");
    assert_eq!(fs::read(dir.join("taken")).unwrap(), b"an earlier share");
    assert!(!dir.join("new1").exists() && !dir.join("new2").exists());

    // A secret over the limit, read after the files are made: they are removed.
    let err = run_err(&dir, &["tss1-011b", "split", "-t", "2", "a", "b"], &vec![0x41; 65_535]);
    assert!(err.contains("longer than the 65534 bytes the secret may be"), "{err}");
    let err = run_err(&dir, &["--hex-input", "tss1-011b", "split", "-t", "2", "a", "b"], b"0g");
    assert!(err.contains("not valid hex"), "{err}");
    assert!(!dir.join("a").exists() && !dir.join("b").exists());
    run_ok(&dir, &["tss1-011b", "split", "-t", "2", "a", "b"], &vec![0x41; 65_534]);
    assert_eq!(fs::read(dir.join("a")).unwrap().len(), 65_535);
}

#[test]
fn recombine_reports_what_is_wrong_with_the_shares() {
    let dir = ScratchDir::new();
    run_ok(&dir, &["tss1-011b", "split", "-t", "2", "s1", "s2", "s3"], SECRET);
    let mut short = fs::read(dir.join("s3")).unwrap();
    short.pop();
    fs::write(dir.join("short"), &short).unwrap();

    for (args, message) in [
        (&["tss1-011b", "recombine", "-t", "0", "s1"][..], "threshold must be from 1 to 255"),
        (
            &["tss1-011b", "recombine", "-t", "3", "s1", "s2"],
            "needs 3 (the threshold) share files; 2",
        ),
        (
            &["tss1-011b", "recombine", "-t", "2", "s1", "missing"],
            "couldn't open the share file 'missing'",
        ),
        (&["tss1-011b", "recombine", "-t", "2", "s1", "s1"], "two shares have the same ID"),
        (&["tss1-011b", "recombine", "-t", "2", "s1", "short"], "not all of one length"),
        (&["--hex-input", "tss1-011b", "recombine", "-t", "2", "s1", "s2"], "not valid hex"),
    ] {
        let err = run_err(&dir, args, b"");
        assert!(err.contains(message), "{args:?}: {err}");
    }
    fs::write(dir.join("long"), vec![1u8; 65_536]).unwrap();
    let err = run_err(&dir, &["tss1-011b", "recombine", "-t", "1", "long"], b"");
    assert!(err.contains("longer than the 65535 bytes a share may be"), "{err}");
}

#[cfg(unix)]
#[test]
fn share_files_are_their_owners_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = ScratchDir::new();
    run_ok(&dir, &["tss1-011b", "split", "-t", "2", "s1", "s2"], SECRET);
    for name in ["s1", "s2"] {
        let mode = fs::metadata(dir.join(name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}
