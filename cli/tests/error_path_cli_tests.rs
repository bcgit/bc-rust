//! The error paths of the commands that hold a secret, driving the built `bc-rust` binary as a
//! subprocess (the harness is the one `aes_cbc_cli_tests.rs` documents): a malformed, mis-encoded
//! or oversized private key or key, a file that cannot be opened, a read of stdin that fails while
//! a key or a signer is live, and a write to stdout that fails or finds its reader gone.
//!
//! A command reports each by returning its error to `main`, which is the one caller of `exit`.
//! What these tests assert is each case's message and exit status. What they cannot see is
//! whether the secrets were dropped on the way: an exit status is the same either way. That rests on the error being returned rather than exited on
//! (`#![deny(clippy::exit)]` in `main.rs`, and the unit tests in `helpers`), and on the key types
//! wiping themselves when dropped, which is the library's to test.

mod common;

use common::{BC_RUST, KEY16, KEY32, pseudo_random, run, run_ok};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The status `exit(-1)` gives: 255 on Unix, and -1 on Windows, which keeps all 32 bits.
const FAILURE: i32 = if cfg!(windows) { -1 } else { 255 };

/// One more byte than a secret may be (`MAX_SECRET_LEN` in `helpers`).
const OVERSIZED: usize = 16 * 1024 + 1;

static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);

/// A fresh path under the temporary directory, holding `contents` when they are given.
fn temp_path(tag: &str, contents: Option<&[u8]>) -> String {
    let n = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
    let mut path: PathBuf = std::env::temp_dir();
    path.push(format!("bc-rust-error-path-{}-{n}-{tag}", std::process::id()));
    if let Some(contents) = contents {
        std::fs::write(&path, contents).expect("write temp file");
    }
    path.to_string_lossy().into_owned()
}

fn temp_file(tag: &str, contents: &[u8]) -> String {
    temp_path(tag, Some(contents))
}

/// Runs a command that must fail before it writes anything, and returns its stderr.
fn failure(args: &[&str], stdin: &[u8]) -> String {
    let out = run(args, stdin);
    assert_eq!(
        out.status.code(),
        Some(FAILURE),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "{args:?} wrote {} bytes", out.stdout.len());
    String::from_utf8(out.stderr).expect("stderr is UTF-8")
}

/// A private key of `cmd`, from its own `keygen`, in a file.
fn key_file(cmd: &str) -> String {
    temp_file(&format!("{cmd}-sk"), &run_ok(&[cmd, "keygen"], b""))
}

/// Each command's refusal of a private key that is five bytes long, which is no key's length.
const MALFORMED_SK: &[(&str, &str)] = &[
    ("ecdsa-p256", "Error: couldn't parse the input as a valid ECDSA P-256 private key."),
    ("ed25519", "Error: couldn't parse the input as a 32-byte Ed25519 private key."),
    ("ed448", "Error: couldn't parse the input as a 57-byte Ed448 private key."),
    (
        "mldsa44",
        "Error: couldn't parse the input as a valid ML-DSA-44 private key or seed (raw bytes; hex needs --hex-input).",
    ),
    (
        "slhdsa-sha2-128f",
        "Error: couldn't parse the input as a valid SLH-DSA-SHA2-128f private key of 64 bytes (raw bytes; hex needs --hex-input).",
    ),
    (
        "mlkem512",
        "Error: couldn't parse the input as a valid ML-KEM-512 private key or seed (raw bytes; hex needs --hex-input).",
    ),
    ("sm2", "Error: couldn't parse the input as a valid SM2 private key."),
    ("x25519", "Error: couldn't parse the input as a 32-byte X25519 private key."),
    ("x448", "Error: couldn't parse the input as a 56-byte X448 private key."),
    ("eccdh-p256", "Error: couldn't parse the input as a valid ECC CDH P-256 private key."),
    (
        "frodokem976-shake",
        "Error: couldn't parse the input as a valid FrodoKEM-976-SHAKE private key or seed (raw bytes; hex needs --hex-input).",
    ),
];

/// A private key that does not parse is refused with the message and status it always had,
/// whether it is read from `--skfile` or stdin, and nothing is written.
#[test]
fn a_malformed_private_key_is_refused() {
    let sk = temp_file("raw5", &[1, 2, 3, 4, 5]);
    for (cmd, expected) in MALFORMED_SK {
        let expected = format!("{expected}\n");
        assert_eq!(failure(&[cmd, "pk-from-sk", "--skfile", &sk], b""), expected, "{cmd}");
        assert_eq!(failure(&[cmd, "pk-from-sk"], &[1, 2, 3, 4, 5]), expected, "{cmd} on stdin");
    }
    // Signing reads the key before the message, so the message is never read.
    for cmd in ["ecdsa-p256", "ed25519", "mldsa44", "slhdsa-sha2-128f"] {
        let (_, expected) = MALFORMED_SK.iter().find(|(c, _)| *c == cmd).unwrap();
        let err = failure(&[cmd, "sign", "--skfile", &sk], b"message");
        assert_eq!(err, format!("{expected}\n"), "{cmd} sign");
    }
}

/// A secret that is not hex under `--hex-input`, or a `--key` that is not hex, is refused before
/// any key is made from it.
#[test]
fn a_secret_that_is_not_hex_is_refused() {
    let hex = temp_file("hexbad", b"zz\n");
    assert_eq!(
        failure(&["ecdsa-p256", "pk-from-sk", "--skfile", &hex, "--hex-input"], b""),
        format!("Error: file '{hex}' is not valid hex: InvalidHexCharacter(0)\n")
    );
    assert_eq!(
        failure(&["ecdsa-p256", "pk-from-sk", "--hex-input"], b"zz"),
        "Error: stdin is not valid hex: InvalidHexCharacter(0)\n"
    );
    assert_eq!(
        failure(&["aes128-cbc", "-d", "encrypt", "--key", "zz"], b"message"),
        "Error: `--key` is not valid hex: InvalidHexCharacter(0)\n"
    );
    assert_eq!(
        failure(&["aes128-cbc", "-d", "encrypt", "--key", "0011"], b"message"),
        "Error: AES-128 needs a 16-byte key, got 2 bytes.\n"
    );
}

/// A secret longer than a secret may be is refused, from a file or stdin, whichever command
/// reads it.
#[test]
fn an_oversized_secret_is_refused() {
    let huge = temp_file("huge", &[0x41; OVERSIZED]);
    let too_long =
        format!("Error: file '{huge}' is longer than the 16384 bytes a secret may be.\n");
    for args in [
        &["ecdsa-p256", "pk-from-sk", "--skfile", &huge][..],
        &["mldsa44", "sign", "--skfile", &huge],
        &["aes128-cbc", "-d", "encrypt", "-k", &huge],
        &["hmac-sha256", "--key-file", &huge],
    ] {
        assert_eq!(failure(args, b"message"), too_long, "{args:?}");
    }
    assert_eq!(
        failure(&["ed25519", "pk-from-sk"], &[0x41; OVERSIZED]),
        "Error: stdin is longer than the 16384 bytes a secret may be.\n"
    );
}

/// An all-zero seed is refused by `keygen-from-seed`, raw and in hex, and as the private key of
/// `pk-from-sk`, `sign` and `decaps`; a seed that is not all zero is taken.
#[test]
fn an_all_zero_seed_is_refused() {
    const REFUSED: &str = "Error: the seed is all zero, which is refused: a seed must be \
                           unpredictable at the parameter set's strength.\n";
    for (cmd, len) in [("mlkem768", 64), ("mldsa65", 32), ("frodokem976-shake", 88)] {
        let zero = vec![0u8; len];
        assert_eq!(failure(&[cmd, "keygen-from-seed"], &zero), REFUSED, "{cmd}");
        let file = temp_file("zero-seed", &zero);
        assert_eq!(failure(&[cmd, "pk-from-sk", "--skfile", &file], b""), REFUSED, "{cmd}");
        let mut nearly = zero;
        nearly[len - 1] = 1;
        run_ok(&[cmd, "keygen-from-seed"], &nearly);
    }
    let seed = temp_file("zero-seed-sign", &[0u8; 32]);
    assert_eq!(failure(&["mldsa65", "sign", "--skfile", &seed], b"message"), REFUSED);
    let seed = temp_file("zero-seed-decaps", &[0u8; 64]);
    assert_eq!(failure(&["mlkem768", "decaps", "--skfile", &seed], &[0u8; 1088]), REFUSED);
    let hex = "00".repeat(64);
    assert_eq!(failure(&["--hex-input", "mlkem768", "keygen-from-seed"], hex.as_bytes()), REFUSED);
}

/// A seed's own last bytes are not taken for a line ending: one that ends in a carriage return,
/// followed by a newline, gives the key of the seed alone, as does one that ends in `\r\n`.
#[test]
fn a_seed_ending_in_a_line_ending_is_not_shortened() {
    for (cmd, len) in [("mlkem768", 64), ("mldsa65", 32), ("frodokem976-shake", 88)] {
        let mut seed = pseudo_random(len, 7);
        seed[len - 1] = b'\r';
        let key = run_ok(&[cmd, "keygen-from-seed"], &seed);
        let with_newline = [&seed[..], b"\n"].concat();
        assert_eq!(run_ok(&[cmd, "keygen-from-seed"], &with_newline), key, "{cmd}: newline");
        seed[len - 2..].copy_from_slice(b"\r\n");
        let key = run_ok(&[cmd, "keygen-from-seed"], &seed);
        let with_crlf = [&seed[..], b"\r\n"].concat();
        assert_eq!(run_ok(&[cmd, "keygen-from-seed"], &with_crlf), key, "{cmd}: CRLF");
    }
}

/// FrodoKEM reads its private key and seed through a buffer larger than other secrets may be
/// (`read_large_secret_file_or_stdin`), and refuses what does not fit it, is not hex, or cannot be
/// opened as the other commands do.
#[test]
fn a_large_secret_is_refused() {
    // 96 KiB, `MAX_SK_INPUT_LEN` in `frodokem_cmd`.
    const LIMIT: usize = 96 * 1024;
    let huge = temp_file("frodo-huge", &vec![0x41; LIMIT + 1]);
    let too_long =
        format!("Error: file '{huge}' is longer than the {LIMIT} bytes a secret may be.\n");
    for action in ["pk-from-sk", "keygen-from-seed"] {
        assert_eq!(
            failure(&["frodokem976-shake", action, "--skfile", &huge], b""),
            too_long,
            "{action}"
        );
    }
    assert_eq!(
        failure(&["frodokem976-shake", "pk-from-sk"], &vec![0x41; LIMIT + 1]),
        format!("Error: stdin is longer than the {LIMIT} bytes a secret may be.\n")
    );
    // At the limit the input is read, and then refused as no key or seed.
    let full = temp_file("frodo-full", &vec![0x41; LIMIT]);
    let (_, not_a_key) = MALFORMED_SK.iter().find(|(c, _)| *c == "frodokem976-shake").unwrap();
    assert_eq!(
        failure(&["frodokem976-shake", "pk-from-sk", "--skfile", &full], b""),
        format!("{not_a_key}\n")
    );
    let hex = temp_file("frodo-hexbad", b"zz\n");
    assert_eq!(
        failure(&["frodokem976-shake", "pk-from-sk", "--skfile", &hex, "--hex-input"], b""),
        format!("Error: file '{hex}' is not valid hex: InvalidHexCharacter(0)\n")
    );
    let missing = temp_path("frodo-missing", None);
    let err = failure(&["frodokem976-shake", "decaps", "--skfile", &missing], &[0u8; 15792]);
    let prefix = format!("Error: couldn't open file '{missing}': ");
    assert!(err.starts_with(&prefix) && err.ends_with('\n'), "{err}");
}

/// A secret file that cannot be opened is reported with the operating system's reason.
#[test]
fn a_secret_file_that_cannot_be_opened_is_reported() {
    let missing = temp_path("missing", None);
    let prefix = format!("Error: couldn't open file '{missing}': ");
    for args in [
        &["ecdsa-p256", "pk-from-sk", "--skfile", &missing][..],
        &["mldsa44", "sign", "--skfile", &missing],
        &["hmac-sha256", "--key-file", &missing],
        &["aes128-gcm", "-d", "encrypt", "-k", &missing],
    ] {
        let err = failure(args, b"message");
        assert!(err.starts_with(&prefix) && err.ends_with('\n'), "{args:?}: {err}");
    }
}

/// A handle whose first read fails. On Unix it is a directory, which reads with `EISDIR`: std
/// takes `EBADF`, the error of a handle not open for reading, for the end of stdin. Elsewhere it
/// is a file open for writing only.
fn unreadable() -> File {
    if cfg!(unix) {
        File::open(std::env::temp_dir()).expect("open the temporary directory")
    } else {
        File::create(temp_path("write-only", None)).expect("create the stdin file")
    }
}

/// Runs `bc-rust <args...>` with stdin [`unreadable`], and returns the exit status, stdout and
/// stderr.
fn run_with_unreadable_stdin(args: &[&str]) -> (ExitStatus, Vec<u8>, String) {
    let stdin = unreadable();
    let out = Command::new(BC_RUST)
        .args(args)
        .stdin(Stdio::from(stdin))
        .output()
        .expect("failed to run bc-rust");
    (out.status, out.stdout, String::from_utf8(out.stderr).expect("stderr is UTF-8"))
}

/// A read of stdin that fails ends the command with an error, with the key, the worker or the
/// signer live where the command has made it by then. Nothing made from the input is written: a
/// signer and a MAC write nothing, and an encryptor only the IV or nonce it generated, before
/// its first read.
#[test]
fn a_failed_read_of_stdin_with_a_key_live_is_reported() {
    let ecdsa = key_file("ecdsa-p256");
    let mldsa = key_file("mldsa44");
    let ed25519 = key_file("ed25519");
    let slhdsa = key_file("slhdsa-sha2-128f");
    for (args, written) in [
        (&["ecdsa-p256", "sign", "--skfile", &ecdsa][..], 0),
        (&["mldsa44", "sign", "--skfile", &mldsa], 0),
        (&["ed25519", "sign", "--skfile", &ed25519], 0),
        (&["slhdsa-sha2-128f", "sign", "--skfile", &slhdsa], 0),
        (&["hmac-sha256", "--key", KEY32], 0),
        (&["aes128-cbc", "-d", "encrypt", "--key", KEY16], 16),
        (&["aes128-ctr", "-d", "encrypt", "--key", KEY16], 12),
        (&["aes128-gcm", "-d", "encrypt", "--key", KEY16], 12),
        (&["chacha20-poly1305", "-d", "encrypt", "--key", KEY32], 12),
    ] {
        let (status, stdout, err) = run_with_unreadable_stdin(args);
        assert_eq!(status.code(), Some(FAILURE), "{args:?}: {err}");
        assert!(err.starts_with("Error: failed to read from stdin: "), "{args:?}: {err}");
        assert_eq!(stdout.len(), written, "{args:?}");
    }
    // A private key read from stdin is a secret read, with that read's own message.
    let (status, _, err) = run_with_unreadable_stdin(&["ecdsa-p256", "pk-from-sk"]);
    assert_eq!(status.code(), Some(FAILURE), "{err}");
    assert!(err.starts_with("Error: couldn't read stdin: "), "{err}");
    // And so is an input that is one: the key to wrap, read whole with the wrapping key live.
    let (status, stdout, err) =
        run_with_unreadable_stdin(&["aes128-kw", "-d", "encrypt", "--key", KEY16]);
    assert_eq!(status.code(), Some(FAILURE), "{err}");
    assert!(err.starts_with("Error: couldn't read stdin: "), "{err}");
    assert!(stdout.is_empty());
}

/// Where the command's stdout goes in [`run_into`].
enum Sink {
    /// A pipe whose read end is closed before the command writes.
    ClosedPipe,
    /// A handle every write to which fails with an error other than a broken pipe: `/dev/full`
    /// on Linux (`ENOSPC`), and elsewhere a file open for reading only. Std takes `EBADF`, the
    /// error of that file on Unix, for a write that succeeded, so [`Sink::UNWRITABLE_FAILS`] says where
    /// there is such a handle.
    Unwritable,
}

impl Sink {
    /// Whether this platform has a handle that fails a write as [`Sink::Unwritable`] needs.
    const UNWRITABLE_FAILS: bool = cfg!(any(target_os = "linux", windows));
}

/// Runs `bc-rust <args...>` with `stdin_bytes` on stdin and stdout sent to `sink`, and returns
/// the exit status and stderr.
fn run_into(args: &[&str], stdin_bytes: &[u8], sink: Sink) -> (ExitStatus, String) {
    let stdout = match sink {
        Sink::ClosedPipe => Stdio::piped(),
        Sink::Unwritable if cfg!(target_os = "linux") => {
            Stdio::from(OpenOptions::new().write(true).open("/dev/full").expect("open /dev/full"))
        }
        Sink::Unwritable => {
            let path = temp_file("read-only", b"");
            Stdio::from(OpenOptions::new().read(true).open(path).expect("open the stdout file"))
        }
    };
    let mut child = Command::new(BC_RUST)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn bc-rust");
    // Closed before stdin is written, so before a command that reads stdin first writes.
    drop(child.stdout.take());
    match child.stdin.take().expect("stdin piped").write_all(stdin_bytes) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
        Err(e) => panic!("failed to write to stdin: {e}"),
    }
    let out = child.wait_with_output().expect("failed to wait for bc-rust");
    (out.status, String::from_utf8(out.stderr).expect("stderr is UTF-8"))
}

/// The commands whose output is a secret or is made with one live: a private key, DRBG output,
/// derived key material, and a stream encrypted under a key. Some write less than std's stdout
/// buffer holds, so it is the flush at the end of the command that fails; others write past it.
fn secret_output_commands(mldsa_sk: &str, ikm: &str) -> Vec<Vec<String>> {
    let k16 = KEY16.to_string();
    [
        &["rng", "--len", "32"][..],
        &["rng", "--len", "100000"],
        &["mldsa44", "keygen"],
        &["ecdsa-p256", "keygen"],
        &["mldsa44", "pk-from-sk", "--skfile", mldsa_sk],
        &["hkdf-sha256", "--ikm-file", ikm, "--len", "32"],
        &["aes128-ctr", "-d", "encrypt", "--key", &k16],
    ]
    .iter()
    .map(|args| args.iter().map(|a| a.to_string()).collect())
    .collect()
}

/// A reader of stdout that has gone away ends each command quietly with status 0, and any other
/// failed write is reported with status 255.
#[test]
fn a_failed_write_to_stdout_keeps_its_exit_status() {
    let mldsa = key_file("mldsa44");
    let ikm = temp_file("ikm", &pseudo_random(32, 3));
    let message = pseudo_random(100_000, 9);
    for args in secret_output_commands(&mldsa, &ikm) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();

        let (status, err) = run_into(&args, &message, Sink::ClosedPipe);
        assert_eq!((status.code(), err.as_str()), (Some(0), ""), "{args:?}");

        if Sink::UNWRITABLE_FAILS {
            let (status, err) = run_into(&args, &message, Sink::Unwritable);
            assert_eq!(status.code(), Some(FAILURE), "{args:?}: {err}");
            assert!(err.starts_with("Error: failed to write to stdout: "), "{args:?}: {err}");
        }
    }
}

/// The verdicts that are not worded as errors keep their wording and status, from the commands
/// that hold a key while they reach them.
#[test]
fn a_verdict_keeps_its_wording_and_status() {
    let ecdsa = key_file("ecdsa-p256");
    let other = key_file("ecdsa-p256");
    let pk = temp_file("other-pk", &run_ok(&["ecdsa-p256", "pk-from-sk", "--skfile", &other], b""));
    assert_eq!(
        failure(&["ecdsa-p256", "check-consistency", "--skfile", &ecdsa, "--pkfile", &pk], b""),
        "FAILURE: pk and sk do not match.\n"
    );

    let mldsa = key_file("mldsa44");
    let other = key_file("mldsa44");
    let pk =
        temp_file("other-mldsa-pk", &run_ok(&["mldsa44", "pk-from-sk", "--skfile", &other], b""));
    assert_eq!(
        failure(&["mldsa44", "check-consistency", "--skfile", &mldsa, "--pkfile", &pk], b""),
        "Error: the public and private keys do not match.\n"
    );

    // A MAC that does not verify, under a key that is live while it is checked.
    assert_eq!(
        failure(&["hmac-sha256", "--key", KEY32, "--verify", &"00".repeat(32)], b"message"),
        "Error: MAC verification failed.\n"
    );
}
