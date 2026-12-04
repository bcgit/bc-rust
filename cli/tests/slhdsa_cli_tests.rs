//! Tests that each of the twelve `slhdsa-*` and twelve `hash-slhdsa-*` subcommands is wired to its
//! own parameter set, and each `hash-slhdsa-*` to its default pre-hash, driving the built
//! `bc-rust` binary as a subprocess with the harness in `common`.
//!
//! Two sets of the same size (SLH-DSA-SHA2-192s and SLH-DSA-SHAKE-192s, say) have keys and
//! signatures of the same lengths, so a subcommand wired to its sibling round-trips with itself;
//! only a known answer tells them apart. Each subcommand verifies one signature of its own `.rsp`
//! file in bc-test-data (`pqc/crypto/slhdsa/`), the first made under a context, and the sibling
//! family's subcommand refuses it. Verification is all a known answer can reach from the command
//! line: the `.rsp` signatures are hedged, from an `optrand` the CLI does not take.
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), which must
//! be cloned alongside this repo at "../bc-test-data". If it is not present the tests print a
//! warning and pass vacuously. The rest of the commands' behaviour is in `test_slhdsa.sh`.

mod common;
use common::{run_err, run_ok, unhex};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const TEST_DATA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bc-test-data");

/// A fresh scratch file path holding `bytes`.
fn temp_file(name: &str, bytes: &[u8]) -> String {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path: PathBuf =
        std::env::temp_dir().join(format!("bc-rust-slhdsa-{}-{n}-{name}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    path.to_string_lossy().into_owned()
}

/// The first record of `pqc/crypto/slhdsa/<file>` whose context is a context (not `none`, the
/// internal interface, nor `zero_length`), as scratch files of its `pk`, `sm` and `context` and
/// its `msg`; `None`, after a warning, if bc-test-data is not there.
fn first_record_with_context(file: &str) -> Option<(String, String, String, Vec<u8>)> {
    if !Path::new(TEST_DATA_DIR).is_dir() {
        eprintln!("WARNING: bc-test-data not found at {TEST_DATA_DIR}; skipping {file}");
        return None;
    }
    let path = format!("{TEST_DATA_DIR}/pqc/crypto/slhdsa/{file}");
    let contents = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    for block in contents.split("\n\n") {
        let value = |key: &str| {
            block.lines().filter_map(|line| line.split_once(" = ")).find(|(k, _)| k.trim() == key)
        };
        let Some((_, context)) = value("context") else { continue };
        let context = context.trim();
        if context == "none" || context == "zero_length" {
            continue;
        }
        let field = |key: &str| {
            let (_, v) = value(key).unwrap_or_else(|| panic!("{file}: a record has no {key}"));
            unhex(v.trim())
        };
        return Some((
            temp_file("pk", &field("pk")),
            temp_file("sig", &field("sm")),
            temp_file("ctx", &unhex(context)),
            field("msg"),
        ));
    }
    panic!("{file}: no record with a context");
}

/// `command verify` accepts the record of `file`, and `sibling verify`, the subcommand of the
/// other hash family at the same size, refuses the same signature as invalid.
fn verifies_its_own_vector(command: &str, sibling: &str, file: &str) {
    let Some((pk, sig, ctx, msg)) = first_record_with_context(file) else { return };
    let args = |command| [command, "verify", "--pkfile", &pk, "--sigfile", &sig, "--ctxfile", &ctx];
    let out = run_ok(&args(command), &msg);
    assert_eq!(String::from_utf8_lossy(&out).trim(), "Signature is valid.", "{command}");
    let err = run_err(&args(sibling), &msg);
    assert!(err.contains("the signature is invalid"), "{sibling} on {file}: {err}");
}

/// One test per parameter set: the pure subcommand on `<set>.rsp`, and the pre-hash one, with no
/// `--hash`, on the file of the hash FIPS 205 pairs the set with, which is its default.
macro_rules! tests {
    ($($t:ident: $set:literal, $sibling:literal, $hash:literal;)*) => {$(
        #[test]
        fn $t() {
            verifies_its_own_vector(
                concat!("slhdsa-", $set),
                concat!("slhdsa-", $sibling),
                concat!($set, ".rsp"),
            );
            verifies_its_own_vector(
                concat!("hash-slhdsa-", $set),
                concat!("hash-slhdsa-", $sibling),
                concat!($set, "-", $hash, ".rsp"),
            );
        }
    )*};
}

tests! {
    sha2_128s: "sha2-128s", "shake-128s", "sha256";
    sha2_128f: "sha2-128f", "shake-128f", "sha256";
    sha2_192s: "sha2-192s", "shake-192s", "sha512";
    sha2_192f: "sha2-192f", "shake-192f", "sha512";
    sha2_256s: "sha2-256s", "shake-256s", "sha512";
    sha2_256f: "sha2-256f", "shake-256f", "sha512";
    shake_128s: "shake-128s", "sha2-128s", "shake128";
    shake_128f: "shake-128f", "sha2-128f", "shake128";
    shake_192s: "shake-192s", "sha2-192s", "shake256";
    shake_192f: "shake-192f", "sha2-192f", "shake256";
    shake_256s: "shake-256s", "sha2-256s", "shake256";
    shake_256f: "shake-256f", "sha2-256f", "shake256";
}

/// The pre-hash is part of what is signed: a signature made under a set's default hash does not
/// verify under another `--hash`, so the test above does pin the default.
#[test]
fn another_hash_does_not_verify() {
    let Some((pk, sig, ctx, msg)) = first_record_with_context("sha2-256f-sha512.rsp") else {
        return;
    };
    let args = |hash| {
        [
            "hash-slhdsa-sha2-256f", "verify", "--pkfile", &pk, "--sigfile", &sig, "--ctxfile",
            &ctx, "--hash", hash,
        ]
    };
    run_ok(&args("sha512"), &msg);
    let err = run_err(&args("shake256"), &msg);
    assert!(err.contains("the signature is invalid"), "{err}");
}

/// A flag given to an action that does not read it is an error, not silently accepted, and is
/// refused before anything is read: none of the files named here exists.
#[test]
fn a_flag_an_action_does_not_read_is_refused() {
    for (args, flag) in [
        (&["slhdsa-sha2-128f", "keygen", "--ctxfile", "none"][..], "--ctxfile"),
        (&["slhdsa-sha2-128f", "keygen", "--skfile", "none"], "--skfile"),
        (&["slhdsa-sha2-128f", "verify", "--skfile", "none"], "--skfile"),
        (&["slhdsa-sha2-128f", "pk-from-sk", "--pkfile", "none"], "--pkfile"),
        (&["slhdsa-sha2-128f", "sign", "--pkfile", "none"], "--pkfile"),
        (&["slhdsa-sha2-128f", "sign", "--sigfile", "none"], "--sigfile"),
        (&["slhdsa-sha2-128f", "verify", "--deterministic"], "--deterministic"),
        (&["slhdsa-sha2-128f", "keygen", "--deterministic"], "--deterministic"),
        (&["hash-slhdsa-sha2-128f", "keygen", "--allow-weak-hash"], "--allow-weak-hash"),
        (&["hash-slhdsa-sha2-128f", "pk-from-sk", "--allow-weak-hash"], "--allow-weak-hash"),
    ] {
        let err = run_err(args, b"");
        assert!(err.contains(&format!("Error: {flag} applies to ")), "{args:?}: {err}");
    }
}
