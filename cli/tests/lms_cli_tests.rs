//! Tests of the `hss` and `lms` subcommands, driving the built `bc-rust` binary as a subprocess
//! with the harness in `common`, over the vectors of RFC 8554 and RFC 9858 (`lms_vectors`).
//!
//! Vectors are read from the bc-test-data repo (https://github.com/bcgit/bc-test-data), found as
//! the test framework's `test_data_loaders` describes. If it is not present the tests fail.

mod common;
#[path = "common/lms_vectors.rs"]
mod lms_vectors;

use common::{BC_RUST, run, temp_file, temp_path, tohex};
use lms_vectors::Vector;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const INVALID: &str = "Error: the signature is invalid.\n";

/// Each subcommand with its vectors.
fn commands() -> [(&'static str, Vec<Vector>); 2] {
    [("hss", lms_vectors::hss()), ("lms", lms_vectors::lms())]
}

/// `command verify` with the key and the signature in files, raw.
fn verify(command: &str, pk: &[u8], sig: &[u8], msg: &[u8]) -> Output {
    let (pk, sig) = (temp_file("pk", pk), temp_file("sig", sig));
    run(&[command, "verify", "--pkfile", &pk, "--sigfile", &sig], msg)
}

fn accepted(out: Output, what: &str) {
    assert_eq!(out.status.code(), Some(0), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, b"Signature is valid.\n", "{what}");
    assert!(out.stderr.is_empty(), "{what}");
}

/// Exit status 255, `error` and no more on stderr, and nothing on stdout.
fn refused(out: Output, error: &str, what: &str) {
    assert_eq!(String::from_utf8_lossy(&out.stderr), error, "{what}");
    assert_eq!(out.status.code(), Some(255), "{what}");
    assert!(out.stdout.is_empty(), "{what}");
}

/// The refusal of a public key, with the library's reason.
fn bad_pk(name: &str, reason: &str) -> String {
    format!(
        "Error: couldn't parse the input as a valid {name} public key (raw bytes; hex needs \
         --hex-input): {reason}.\n"
    )
}

/// `bytes` with the lowest bit of the byte at `at` changed.
fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] ^= 1;
    bytes
}

#[test]
fn the_rfc_vectors_verify() {
    for (command, vectors) in commands() {
        for Vector { name, pk, msg, sig } in vectors {
            accepted(verify(command, &pk, &sig, &msg), &format!("{command} {name}"));
        }
    }
}

/// `--hex-input` is for the key and the signature, and leaves the message as it is.
#[test]
fn a_key_and_signature_in_hex_need_hex_input() {
    for (command, vectors) in commands() {
        let Vector { name, pk, msg, sig } = &vectors[0];
        let pk = temp_file("pk.hex", tohex(pk).as_bytes());
        let sig = temp_file("sig.hex", tohex(sig).as_bytes());
        let args = [command, "verify", "--pkfile", &pk, "--sigfile", &sig, "--hex-input"];
        accepted(run(&args, msg), &format!("{command} {name}"));
        assert_eq!(run(&args[..6], msg).status.code(), Some(255), "{command} {name}");
    }
}

/// A message that reaches the command in two reads.
#[test]
fn a_message_in_pieces_verifies() {
    for (command, vectors) in commands() {
        let Vector { name, pk, msg, sig } = &vectors[0];
        let (pk, sig) = (temp_file("pk", pk), temp_file("sig", sig));
        let mut child = Command::new(BC_RUST)
            .args([command, "verify", "--pkfile", &pk, "--sigfile", &sig])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let (first, second) = msg.split_at(msg.len() / 2);
        stdin.write_all(first).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        stdin.write_all(second).unwrap();
        drop(stdin);
        accepted(child.wait_with_output().unwrap(), &format!("{command} {name}"));
    }
}

/// A read of the message that fails is reported as that, and gives no verdict: what was read by
/// then could be the whole message.
#[test]
#[cfg(unix)]
fn a_failed_read_of_the_message_is_reported() {
    for (command, vectors) in commands() {
        let Vector { pk, sig, .. } = &vectors[0];
        let (pk, sig) = (temp_file("pk", pk), temp_file("sig", sig));
        // A directory opens and does not read.
        let stdin =
            std::fs::File::open(std::env::temp_dir()).expect("open the temporary directory");
        let out = Command::new(BC_RUST)
            .args([command, "verify", "--pkfile", &pk, "--sigfile", &sig])
            .stdin(Stdio::from(stdin))
            .output()
            .expect("failed to run bc-rust");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.starts_with("Error: failed to read from stdin: "), "{command}: {err}");
        assert_eq!(out.status.code(), Some(255), "{command}");
        assert!(out.stdout.is_empty(), "{command}");
    }
}

#[test]
fn another_message_is_refused() {
    for (command, vectors) in commands() {
        for Vector { name, pk, msg, sig } in vectors {
            let what = format!("{command} {name}");
            refused(verify(command, &pk, &sig, &flipped(&msg, 0)), INVALID, &what);
            refused(verify(command, &pk, &sig, &msg[..msg.len() - 1]), INVALID, &what);
            refused(verify(command, &pk, &sig, &[&msg[..], &[0]].concat()), INVALID, &what);
            refused(verify(command, &pk, &sig, b""), INVALID, &what);
        }
    }
    // Of more than one of the 1 KiB reads.
    let Vector { pk, msg, sig, .. } = &lms_vectors::hss()[0];
    refused(verify("hss", pk, sig, &msg.repeat(50)), INVALID, "hss, a long message");
}

/// A bit changed in each field of a signature, and a signature that is cut short, runs on or is
/// not there. In RFC 8554's Test Case 1 the first LMS signature is over a public key, which is
/// checked before the message is read.
#[test]
fn another_signature_is_refused() {
    for (command, vectors) in commands() {
        for Vector { name, pk, msg, sig } in vectors {
            let len = sig.len();
            // Nspk or q, the typecode after it, one of the randomizer or the hash chains, and
            // the last of the path.
            for at in [3, 7, 11, len / 4, len / 2, len - 1] {
                let what = format!("{command} {name}, byte {at}");
                refused(verify(command, &pk, &flipped(&sig, at), &msg), INVALID, &what);
            }
            let long = [&sig[..], &[0]].concat();
            for sig in [&sig[..len - 1], &sig[..len / 2], &sig[..3], b"", &long] {
                let what = format!("{command} {name}, {} bytes of {len}", sig.len());
                refused(verify(command, &pk, sig, &msg), INVALID, &what);
            }
        }
    }
}

/// A public key that is well formed and not the signer's: another tree, another I, and, for
/// HSS, another number of levels.
#[test]
fn another_key_is_refused() {
    for (command, vectors) in commands() {
        let Vector { name, pk, msg, sig } = &vectors[0];
        refused(verify(command, &vectors[1].pk, sig, msg), INVALID, &format!("{command} {name}"));
        for at in [pk.len() - 1, pk.len() - 33] {
            let what = format!("{command} {name}, byte {at}");
            refused(verify(command, &flipped(pk, at), sig, msg), INVALID, &what);
        }
    }
    let Vector { pk, msg, sig, .. } = &lms_vectors::hss()[0];
    refused(verify("hss", &flipped(pk, 3), sig, msg), INVALID, "hss with L = 3");
}

/// A key of a length that its typecodes do not give, and a number of levels that is not 1 to 8.
#[test]
fn a_malformed_key_is_refused() {
    for (command, vectors) in commands() {
        let (name, lms_at) = if command == "hss" { ("HSS", 4) } else { ("LMS", 0) };
        for Vector { pk, msg, sig, .. } in vectors {
            let long = [&pk[..], &[0]].concat();
            for (pk, reason) in [
                (&pk[..pk.len() - 1], "LMS public key: wrong length"),
                (&long, "LMS public key: wrong length"),
                (&pk[..lms_at + 7], "LMS public key: shorter than its typecodes"),
            ] {
                refused(verify(command, pk, &sig, &msg), &bad_pk(name, reason), reason);
            }
        }
    }
    let Vector { pk, msg, sig, .. } = &lms_vectors::hss()[0];
    let error = bad_pk("HSS", "HSS public key: shorter than L");
    refused(verify("hss", b"", sig, msg), &error, "an empty key");
    for levels in [0, 9] {
        let pk = [&[0, 0, 0, levels], &pk[4..]].concat();
        let error = bad_pk("HSS", "HSS public key: L is not between 1 and 8");
        refused(verify("hss", &pk, sig, msg), &error, &format!("L = {levels}"));
    }
}

/// Typecodes outside SP 800-208, Section 4: 0, which RFC 8554 reserves, and the first after the
/// last of each table; and sets that each are in it, over two hash functions.
#[test]
fn a_parameter_set_outside_sp_800_208_is_refused() {
    for (command, vectors) in commands() {
        let (name, lms_at) = if command == "hss" { ("HSS", 4) } else { ("LMS", 0) };
        // LMS_SHA256_M32_H5 or _H10 with an LM-OTS set of SHA-256 and n of 32.
        let Vector { pk, msg, sig, .. } = &vectors[0];
        for (at, typecode, reason) in [
            (lms_at, 0, "LMS public key: not an LMS parameter set of SP 800-208"),
            (lms_at, 0x19, "LMS public key: not an LMS parameter set of SP 800-208"),
            (lms_at + 4, 0, "LMS public key: not an LM-OTS parameter set of SP 800-208"),
            (lms_at + 4, 0x11, "LMS public key: not an LM-OTS parameter set of SP 800-208"),
            (lms_at + 4, 0x0c, "LMS public key: LMS and LM-OTS hash functions differ"),
        ] {
            let mut pk = pk.clone();
            pk[at + 3] = typecode;
            let what = format!("{command}, typecode {typecode:#x} at {at}");
            refused(verify(command, &pk, sig, msg), &bad_pk(name, reason), &what);
        }
    }
}

/// An HSS key is not read as an LMS key, nor an LMS key as an HSS one.
#[test]
fn the_other_encoding_is_refused() {
    for (command, other, vectors) in
        [("hss", "LMS", lms_vectors::lms()), ("lms", "HSS", lms_vectors::hss())]
    {
        for Vector { name, pk, msg, sig } in vectors {
            let out = verify(command, &pk, &sig, &msg);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let what = format!("{command} with the {other} key of {name}: {stderr}");
            assert_eq!(out.status.code(), Some(255), "{what}");
            assert!(out.stdout.is_empty(), "{what}");
            assert!(stderr.starts_with("Error: couldn't parse the input as a valid "), "{what}");
        }
    }
}

#[test]
fn a_missing_file_is_refused() {
    let none = temp_path("none");
    for (command, vectors) in commands() {
        let pk = temp_file("pk", &vectors[0].pk);
        let what = command;
        refused(run(&[command, "verify"], b""), "Error: no pkfile provided.\n", what);
        refused(
            run(&[command, "verify", "--pkfile", &pk], b""),
            "Error: no sigfile provided.\n",
            what,
        );
        for args in [
            [command, "verify", "--pkfile", &none, "--sigfile", &none],
            [command, "verify", "--pkfile", &pk, "--sigfile", &none],
        ] {
            let out = run(&args, b"");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.starts_with(&format!("Error: couldn't read file '{none}': ")),
                "{stderr}"
            );
            assert_eq!(out.status.code(), Some(255), "{args:?}");
        }
    }
}

/// Verification is the one action: a usage error, status 2, for the others a signature
/// subcommand has.
#[test]
fn nothing_is_generated_or_signed() {
    for command in ["hss", "lms"] {
        for action in ["keygen", "sign", "pk-from-sk"] {
            let out = run(&[command, action], b"");
            assert_eq!(out.status.code(), Some(2), "{command} {action}");
            assert!(out.stdout.is_empty(), "{command} {action}");
        }
        assert_eq!(run(&[command], b"").status.code(), Some(2), "{command}");
    }
}
