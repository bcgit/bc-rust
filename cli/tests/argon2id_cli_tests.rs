//! `argon2id`: RFC 9106 Section 5.3's vector, the same tag on any number of threads, the defaults
//! and the refusals. That `bc-rust-fips` has no such command is in
//! `cli-fips/tests/fips_cli_tests.rs`.

mod common;
use common::{run_err_silent, run_ok, temp_file, unhex};

/// Section 5.3's tag.
const RFC_TAG: &str = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659";

/// A command that needs little memory, with the options of `more` after it.
fn small<'a>(more: &[&'a str]) -> Vec<&'a str> {
    [&["argon2id", "-m", "64", "-t", "1", "-p", "2", "--salt", "73616c74", "-x"], more].concat()
}

#[test]
fn rfc_9106_section_5_3() {
    let password = temp_file("argon2id-password", &[1; 32]);
    let salt = temp_file("argon2id-salt", &[2; 16]);
    let secret = temp_file("argon2id-secret", &[3; 8]);
    let ad = temp_file("argon2id-ad", &[4; 12]);
    let cost = ["argon2id", "--memory", "32", "--passes", "3", "--lanes", "4", "--len", "32"];
    for threads in ["1", "2", "4", "9"] {
        let inputs = [
            "--threads", threads, "--password-file", &password, "--salt-file", &salt,
            "--secret-file", &secret, "--ad-file", &ad,
        ];
        assert_eq!(run_ok(&[&cost[..], &inputs].concat(), b""), unhex(RFC_TAG), "{threads}");
    }
    let inputs = [
        "--salt",
        "02020202020202020202020202020202",
        "--secret-file",
        &secret,
        "--ad",
        "040404040404040404040404",
        "-x",
    ];
    let hex = run_ok(&[&cost[..], &inputs].concat(), &[1; 32]);
    assert_eq!(String::from_utf8(hex).unwrap().trim_end(), RFC_TAG);
}

/// m, t and p default to RFC 9106 Section 4's second recommended option.
#[test]
fn the_defaults_are_the_second_recommended_option() {
    let derive = |cost: &[&str]| {
        let args = ["argon2id", "--salt", "73616c74", "--len", "32"];
        run_ok(&[&args[..], cost].concat(), b"password")
    };
    let all = ["-m", "65536", "-t", "3", "-p", "4", "--threads", "4"];
    assert_eq!(derive(&[]), derive(&all));
}

/// Each input counts, a trailing newline on the password included.
#[test]
fn every_input_counts() {
    let secret = temp_file("argon2id-pepper", b"pepper");
    let base = run_ok(&small(&["--len", "32"]), b"password");
    for more in [
        &["--len", "32", "--ad", "00"][..],
        &["--len", "32", "--secret-file", &secret],
        &["--len", "33"],
    ] {
        assert_ne!(run_ok(&small(more), b"password")[..64], base[..64], "{more:?}");
    }
    assert_ne!(run_ok(&small(&["--len", "32"]), b"password\n"), base);
}

#[test]
fn bad_requests_are_refused() {
    let empty = temp_file("argon2id-empty", b"");
    let refused = |args: &[&str], stdin: &[u8], what: &str| {
        let said = run_err_silent(args, stdin);
        assert!(said.contains(what), "{args:?}: {said}");
    };
    let cost = |m, t, p| ["argon2id", "-m", m, "-t", t, "-p", p, "--salt", "00", "--len", "32"];
    refused(&cost("31", "1", "4"), b"pw", "m must be at least 8 * p");
    refused(&cost("32", "0", "4"), b"pw", "t must be at least 1");
    refused(&cost("32", "1", "0"), b"pw", "p must be from 1 to 2^24 - 1");
    refused(&["argon2id", "--len", "32"], b"pw", "--salt");
    refused(&small(&["--len", "3"]), b"pw", "at least 4 bytes");
    refused(&small(&["--len", "16321"]), b"pw", "at most 16320");
    refused(&small(&["--len", "32"]), b"", "the password is empty");
    refused(&small(&["--len", "32", "--secret-file", &empty]), b"pw", "the secret value is empty");
    refused(&small(&["--len", "32", "--threads", "0"]), b"pw", "--threads");
    // 64 MiB and 4 KiB, and the default limit of 256 MiB.
    refused(
        &[
            "argon2id", "-m", "65540", "-p", "1", "--max-memory", "64", "--salt", "00", "--len",
            "32",
        ],
        b"pw",
        "--max-memory",
    );
    refused(&cost("262148", "1", "1"), b"pw", "--max-memory");
}
