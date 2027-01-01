//! The approved-mode `bc-rust-fips`: it runs the pre-operational self-tests before anything else,
//! and each CAST at the first use of its algorithm, offers only the
//! subcommands, and the actions of them, that are approved services of the FIPS module, gives the
//! library's answers through them, and has no failure hook. Built with the software integrity test
//! (`--cfg bouncycastle_fips_integrity`), it refuses to run until its binary HMAC is written.
//!
//! The tests of a program built with a `cfg` build `bc-rust-fips` again, so they are
//! `#[ignore]`d: `cargo test -p cli-fips --test fips_cli_tests -- --ignored` runs them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data, bc_test_data_json};

#[path = "../../cli/tests/common/fips_install.rs"]
mod fips_install;
#[path = "../../cli/tests/common/lms_vectors.rs"]
mod lms_vectors;

/// The approved-mode CLI as built.
const BC_RUST_FIPS: &str = env!("CARGO_BIN_EXE_bc-rust-fips");

/// The exit status of an invocation stopped by a failed self-test.
const SELF_TEST_FAILED: i32 = 3;

/// Runs `program` with `args` and `stdin_bytes` on stdin.
fn run_program(program: &Path, args: &[&str], stdin_bytes: &[u8]) -> Output {
    use std::io::Write;
    // The tests run on threads of one process, and some write their own copy of a program. A
    // child forked by one thread while another has its copy open for writing inherits that
    // descriptor until it execs, and running the copy in that window fails with ETXTBSY.
    let mut child = loop {
        match Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            child => break child.expect("failed to spawn bc-rust-fips"),
        }
    };
    // A command that exits before reading stdin closes the pipe; that is not a test failure.
    let _ = child.stdin.as_mut().expect("stdin piped").write_all(stdin_bytes);
    child.wait_with_output().expect("failed to wait for bc-rust-fips")
}

/// The first line of stderr of every start of a `bc-rust-fips` built without the software
/// integrity test, as the one under test is.
const NO_INTEGRITY_NOTICE: &str = "bc-rust-fips: NOT THE VALIDATED BINARY: built without the FIPS \
     140-3 software integrity test (no `--cfg bouncycastle_fips_integrity`), for testing only; \
     build it with that cfg and write its value with `cargo bc-fips install <program>` \
     (bc-fips-tools-rust), or with `cargo run -p bouncycastle-fips --example \
     install_integrity_hmac -- <program>` in a bc-rust checkout\n";

/// What `out` has on stderr after the notice, which must be its first line.
fn stderr_after_notice(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let rest = stderr.strip_prefix(NO_INTEGRITY_NOTICE);
    rest.unwrap_or_else(|| panic!("stderr does not start with the notice: {stderr}")).to_string()
}

fn run(args: &[&str], stdin_bytes: &[u8]) -> Output {
    run_program(Path::new(BC_RUST_FIPS), args, stdin_bytes)
}

fn ok(out: Output) -> Vec<u8> {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

#[test]
fn self_test_command_reports_every_algorithm_passed() {
    let out = String::from_utf8(ok(run(&["fips-self-test"], b""))).unwrap();
    // In the order they run (bouncycastle_fips::SELF_TESTED); this build has neither integrity
    // test, and says so of the software integrity test.
    assert_eq!(
        out,
        "SHA-1: Passed\nSHA-256: Passed\nSHA-512: Passed\nHMAC: Passed\n\
         software integrity: not compiled in\n\
         SHA-3: Passed\nAES: Passed\n\
         Triple-DES: Passed\nAscon-Hash256: Passed\nAscon-AEAD128: Passed\nHKDF: Passed\n\
         one-step KDF: Passed\nANSI X9.63 KDF: Passed\nPBKDF2: Passed\nKBKDF: Passed\n\
         Hash_DRBG: Passed\nHMAC_DRBG: Passed\nCTR_DRBG: Passed\nECDSA: Passed\n\
         Ed25519: Passed\nEd448: Passed\nECC CDH: Passed\nRSA: Passed\nSLH-DSA: Passed\nLMS: Passed\n\
         ML-KEM: Passed\nML-KEM (low-memory): Passed\nML-DSA: Passed\nML-DSA (low-memory): Passed\n"
    );
}

/// A reader of stdout that has gone away ends `fips-info` and `fips-self-test` quietly with
/// status 0, as it does every other command. The read end is closed before the command starts,
/// so its first write fails.
#[test]
fn a_closed_stdout_ends_the_fips_commands_quietly() {
    for command in ["fips-info", "fips-self-test"] {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let out = Command::new(BC_RUST_FIPS)
            .arg(command)
            .stdin(Stdio::null())
            .stdout(writer)
            .stderr(Stdio::piped())
            .output()
            .expect("failed to run bc-rust-fips");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!((out.status.code(), &*stderr), (Some(0), NO_INTEGRITY_NOTICE), "{command}");
    }
}

/// The published answers, through the command: a hash of each family, an HMAC and HKDF.
#[test]
fn hashes_macs_and_hkdf_give_the_published_answers() {
    // SHA-256("abc") and SHA3-256("abc"), as hex.
    assert_eq!(
        ok(run(&["sha256", "-x"], b"abc")),
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
    );
    assert_eq!(
        ok(run(&["sha3-256", "-x"], b"abc")),
        b"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532\n"
    );

    // RFC 4231 Section 4.2, Test Case 1, HMAC-SHA-256 (a 20-byte key: Test Case 2's 4-byte one
    // is refused for generation, see `short_mac_keys_are_refused`); it verifies under its own
    // value and not over another message.
    let (key, data) = ("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", b"Hi There");
    let mac = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    assert_eq!(ok(run(&["hmac-sha256", "--key", key, "-x"], data)), format!("{mac}\n").as_bytes());
    assert!(run(&["hmac-sha256", "--key", key, "--verify", mac], data).status.success());
    assert!(!run(&["hmac-sha256", "--key", key, "--verify", mac], b"Hi There!").status.success());

    // RFC 5869 Appendix A.1, Test Case 1.
    let okm = ok(run(
        &[
            "hkdf-sha256",
            "--ikm",
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "--salt",
            "000102030405060708090a0b0c",
            "--additional-input",
            "f0f1f2f3f4f5f6f7f8f9",
            "--len",
            "42",
            "-x",
        ],
        b"",
    ));
    assert_eq!(
        okm,
        b"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865\n"
    );
}

/// A refusal: exit status 255, an `Error:` line naming `what`, and nothing on stdout.
fn refused(out: Output, what: &str) {
    let stderr = stderr_after_notice(&out);
    assert_eq!(out.status.code(), Some(255), "{stderr}");
    assert!(stderr.starts_with("Error: ") && stderr.contains(what), "{stderr}");
    assert!(out.stdout.is_empty());
}

/// SP 800-131A Rev. 2 Table 9: HMAC generation and KMAC under a key of less than 112 bits are
/// disallowed; HMAC verification under one is legacy use, and still offered. 14 bytes is enough.
#[test]
fn short_mac_keys_are_refused() {
    let short = "000102030405060708090a0b0c"; // 13 bytes
    let enough = "000102030405060708090a0b0c0d"; // 14 bytes, 112 bits
    for args in [
        &["hmac-sha256", "--key", short, "-x"][..],
        &["hmac-sha3-512", "--key", short, "-x"],
        &["kmac128", "32", "--key", short, "-x"],
        &["kmac256", "64", "--key", short, "-x"],
        &["kmac128", "32", "--key", short, "--verify", &"00".repeat(32)],
        &["kmacxof128", "16", "--key", short, "-x"],
        &["kmacxof256", "16", "--key", short, "-x"],
    ] {
        refused(run(args, b"abc"), "112 bits");
    }
    for args in [
        &["hmac-sha256", "--key", enough, "-x"][..],
        &["kmac128", "32", "--key", enough, "-x"],
        &["kmacxof256", "16", "--key", enough, "-x"],
    ] {
        ok(run(args, b"abc"));
    }

    // RFC 4231 Section 4.3, Test Case 2, HMAC-SHA-256: its 4-byte key is refused for generation
    // and verifies the published value, as legacy use.
    let (key, data) = ("4a656665", b"what do ya want for nothing?");
    let mac = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    refused(run(&["hmac-sha256", "--key", key, "-x"], data), "112 bits");
    assert!(run(&["hmac-sha256", "--key", key, "--verify", mac], data).status.success());
    assert!(
        !run(&["hmac-sha256", "--key", key, "--verify", mac], b"what do ya want for nothing!")
            .status
            .success()
    );
}

/// A salt of 16 bytes, SP 800-132 Section 5.1's 128 bits, and one a byte short of it.
const SALT_16: &str = "000102030405060708090a0b0c0d0e0f";
const SALT_15: &str = "000102030405060708090a0b0c0d0e";

/// A password of 14 bytes, the least `pbkdf2` and `scrypt` take, and one a byte short of it.
const PASSWORD_14: &[u8] = b"fourteen bytes";
const PASSWORD_13: &[u8] = b"thirteen byte";

/// `pbkdf2` and `scrypt` are offered, over the approved hashes alone, and named in the help.
#[test]
fn pbkdf2_and_scrypt_are_offered() {
    let help = String::from_utf8(ok(run(&["--help"], b""))).unwrap();
    for command in ["pbkdf2", "scrypt"] {
        assert!(help.lines().any(|l| l.trim_start().starts_with(&format!("{command} "))), "{help}");
        let help = String::from_utf8(ok(run(&[command, "--help"], b""))).unwrap();
        assert!(help.contains("at least 16 bytes") && help.contains("IG D.N"), "{help}");
    }
    let derive = |prf: &str| {
        run(
            &["pbkdf2", "--prf", prf, "--salt", SALT_16, "-c", "2", "--len", "14", "-x"],
            PASSWORD_14,
        )
    };
    let mut keys = Vec::new();
    for prf in [
        "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512", "hmac-sha3-224",
        "hmac-sha3-256", "hmac-sha3-384", "hmac-sha3-512",
    ] {
        let key = hex_output(derive(prf));
        assert_eq!(key.len(), 14, "{prf}");
        assert!(!keys.contains(&key), "{prf} derived another PRF's key");
        keys.push(key);
    }
    // A hash that is not approved, or that the module does not name for PBKDF2, is no value of
    // `--prf`.
    for prf in ["hmac-sha1", "hmac-sm3", "hmac-ripemd160", "hmac-blake2b-512", "sha256"] {
        let out = derive(prf);
        assert_eq!(out.status.code(), Some(2), "{prf}");
        assert!(out.stdout.is_empty(), "{prf}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(&format!("invalid value '{prf}' for '--prf <PRF>'")), "{stderr}");
    }
}

/// PBKDF2 gives ACVP's answers (bc-test-data's `PBKDF-1.0-live`: tcId 20 over HMAC-SHA2-256,
/// with the password on stdin and the salt inline, and tcId 74 over HMAC-SHA3-256, both from
/// files), whose passwords, salts and keys are over the minimums.
#[test]
fn pbkdf2_gives_the_acvp_answers() {
    let file = scratch("fips-cli-pbkdf2-acvp");
    let set = "crypto/acvp/trimmed-samples/PBKDF-1.0-live";
    let (prompt, expected) =
        (bc_test_data_json(set, "prompt.json"), bc_test_data_json(set, "expectedResults.json"));
    // A `tcId` is one case of the whole set; the answers' groups do not name their HMAC.
    let case = |doc: &Value, tc_id: u64| {
        let groups = doc["testGroups"].as_array().unwrap().iter();
        let mut found = groups.flat_map(|group| {
            let tests = group["tests"].as_array().unwrap().iter();
            tests.filter(|t| t["tcId"] == tc_id).map(move |t| (group.clone(), t.clone()))
        });
        let case = found.next().unwrap_or_else(|| panic!("no tcId {tc_id}"));
        assert!(found.next().is_none(), "two cases with tcId {tc_id}");
        case
    };
    for (hmac_alg, prf, tc_id, inline) in
        [("SHA2-256", "hmac-sha256", 20, true), ("SHA3-256", "hmac-sha3-256", 74, false)]
    {
        let (group, test) = case(&prompt, tc_id);
        assert_eq!(group["hmacAlg"], hmac_alg, "tcId {tc_id}");
        let (password, salt) = (test["password"].as_str().unwrap(), test["salt"].as_str().unwrap());
        let count = test["iterationCount"].as_u64().unwrap().to_string();
        let bits = test["keyLen"].as_u64().unwrap();
        assert!(salt.len() / 2 >= 16 && bits >= 112 && bits % 8 == 0, "tcId {tc_id}");
        assert!(password.len() >= 14, "tcId {tc_id}");
        let len = (bits / 8).to_string();
        let common = ["pbkdf2", "--prf", prf, "-c", &count, "--len", &len, "-x"];
        let derived = if inline {
            run(&[&common[..], &["--salt", salt]].concat(), password.as_bytes())
        } else {
            let (password, salt) =
                (file("password", password.as_bytes()), file("salt", &unhex(salt)));
            run(&[&common[..], &["--password-file", &password, "--salt-file", &salt]].concat(), b"")
        };
        let (_, answer) = case(&expected, tc_id);
        assert_eq!(hex_output(derived), unhex(answer["derivedKey"].as_str().unwrap()), "{tc_id}");
    }
}

/// scrypt gives the library's answer. RFC 7914 Section 12's salts are "", "NaCl" and
/// "SodiumChloride", none of 16 bytes, so there is no published answer the command may give:
/// the second vector's N, r and p here, under a password of 14 bytes and a salt of 16.
#[test]
fn scrypt_gives_the_library_s_answer() {
    use bouncycastle::core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
    use bouncycastle::digest::scrypt::{Scrypt, ScryptParams};

    let scrypt = Scrypt::new(ScryptParams::new(10, 8, 16).unwrap());
    let password = KeyMaterial::<14>::from_bytes_as_type(PASSWORD_14, KeyType::Unknown).unwrap();
    let mut key = KeyMaterial::<64>::new();
    assert_eq!(scrypt.derive_key_out(&password, &unhex(SALT_16), 64, &mut key), Ok(64));

    let args = ["scrypt", "-n", "10", "-r", "8", "-p", "16", "--salt", SALT_16, "--len", "64"];
    assert_eq!(ok(run(&args, PASSWORD_14)), key.ref_to_bytes());
    // The same from files, r at its default of 8.
    let file = scratch("fips-cli-scrypt");
    let (password, salt) = (file("password", PASSWORD_14), file("salt", &unhex(SALT_16)));
    let args = [
        "scrypt", "--log2-n", "10", "--password-file", &password, "--salt-file", &salt, "-p", "16",
        "--len", "64", "-x",
    ];
    assert_eq!(hex_output(run(&args, b"")), key.ref_to_bytes());
}

/// SP 800-132 Section 5.1: at least 128 bits of salt; Section 5: a key of at least 112 bits. A
/// salt of 15 bytes and a key of 13 are refused before the password is read, by `pbkdf2` and by
/// `scrypt`, and 16 and 14 are taken. Neither has a least iteration count or N, r and p.
#[test]
fn pbkdf2_and_scrypt_refuse_a_short_salt_and_a_short_key() {
    let file = scratch("fips-cli-kdf-minimums");
    let (salt_15, salt_16) = (file("salt15", &[7; 15]), file("salt16", &[7; 16]));
    // A password file that does not exist: a refusal on the lengths comes before it is opened.
    let no_password = ["--password-file", "/nonexistent/password"];
    for (service, command) in [
        ("PBKDF2", &["pbkdf2", "--prf", "hmac-sha256", "-c", "1"][..]),
        ("scrypt", &["scrypt", "-n", "1", "-r", "1"]),
    ] {
        let derive = |args: &[&str]| run(&[command, args, &["-x"]].concat(), PASSWORD_14);
        for salt in [&["--salt", SALT_15][..], &["--salt-file", &salt_15], &["--salt", ""]] {
            let salt_error = format!(
                "{service} needs a salt of at least 128 bits (16 bytes) in approved mode (SP \
                 800-132 Section 5.1); got {} bytes.",
                if salt[1].is_empty() { 0 } else { 15 }
            );
            refused(derive(&[salt, &["--len", "32"]].concat()), &salt_error);
            refused(derive(&[salt, &["--len", "32"], &no_password].concat()), &salt_error);
        }
        for len in ["13", "1", "0"] {
            let key_error = format!(
                "{service} needs a derived key of at least 112 bits (14 bytes) in approved mode \
                 (SP 800-132 Section 5); got --len {len}."
            );
            refused(derive(&["--salt", SALT_16, "--len", len]), &key_error);
            refused(
                derive(&[&["--salt", SALT_16, "--len", len], &no_password[..]].concat()),
                &key_error,
            );
        }
        // The boundary: 16 bytes of salt, inline and from a file, and 14 of key.
        assert_eq!(hex_output(derive(&["--salt", SALT_16, "--len", "14"])).len(), 14, "{service}");
        assert_eq!(hex_output(derive(&["--salt-file", &salt_16, "--len", "14"])).len(), 14);
        assert_eq!(hex_output(derive(&["--salt", SALT_16, "--len", "32"])).len(), 32, "{service}");
    }
}

/// `pbkdf2` without `-c` runs 1000 iterations, the minimum SP 800-132 Section 5.2 recommends,
/// and says so in its help; no count is refused but 0, and a count of 1 gives another key.
#[test]
fn pbkdf2_s_iteration_count_defaults_to_1000_and_has_no_minimum() {
    let derive = |count: &[&str]| {
        let args = ["pbkdf2", "--prf", "hmac-sha256", "--salt", SALT_16, "--len", "32", "-x"];
        hex_output(run(&[&args[..], count].concat(), PASSWORD_14))
    };
    let default = derive(&[]);
    assert_eq!(default.len(), 32);
    assert_eq!(default, derive(&["-c", "1000"]));
    assert_eq!(default, derive(&["--iterations", "1000"]));
    assert_ne!(default, derive(&["-c", "999"]));
    let one = derive(&["-c", "1"]);
    assert_eq!(one.len(), 32);
    assert_ne!(default, one);

    let help = String::from_utf8(ok(run(&["pbkdf2", "--help"], b""))).unwrap();
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for said in ["SP 800-132 Section 5.2", "Security Policy (FIPS 140-3 IG D.N)", "[default: 1000]"]
    {
        assert!(help.contains(said), "{said}: {help}");
    }
}

/// A password of 13 bytes is refused by `pbkdf2` and by `scrypt`, from stdin and from a file,
/// with nothing derived, and one of 14 is taken: the 112 bits asked of an HMAC key.
#[test]
fn pbkdf2_and_scrypt_refuse_a_short_password() {
    let file = scratch("fips-cli-kdf-password");
    let (file_13, file_14) = (file("password13", PASSWORD_13), file("password14", PASSWORD_14));
    for (service, command) in [
        ("PBKDF2", &["pbkdf2", "--prf", "hmac-sha256", "-c", "1"][..]),
        ("scrypt", &["scrypt", "-n", "1", "-r", "1"]),
    ] {
        let command = [command, &["--salt", SALT_16, "--len", "32", "-x"]].concat();
        let from_file = |path: &str| run(&[&command[..], &["--password-file", path]].concat(), b"");
        let error = |len: usize| {
            format!(
                "{service} needs a password of at least 112 bits (14 bytes) in approved mode; \
                 got {len} bytes."
            )
        };
        refused(run(&command, PASSWORD_13), &error(13));
        refused(from_file(&file_13), &error(13));
        refused(run(&command, b"p"), &error(1));
        // In hex, it is the bytes that count: 26 digits are 13.
        refused(run(&[&["--hex-input"], &command[..]].concat(), &[b'6'; 26]), &error(13));
        let key = hex_output(run(&command, PASSWORD_14));
        assert_eq!(key.len(), 32, "{service}");
        assert_eq!(hex_output(from_file(&file_14)), key, "{service}");
        assert_eq!(
            hex_output(run(&[&["--hex-input"], &command[..]].concat(), &[b'6'; 28])).len(),
            32
        );
    }
}

/// SP 800-185 Sec 8.4.2: KMACXOF, like KMAC, gives at least 4 bytes.
#[test]
fn kmacxof_refuses_an_output_under_4_bytes() {
    let key = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    for command in ["kmacxof128", "kmacxof256"] {
        for length in ["0", "1", "3"] {
            refused(run(&[command, length, "--key", key, "-x"], b"abc"), "Sec 8.4.2");
        }
        assert_eq!(ok(run(&[command, "4", "--key", key, "-x"], b"abc")).len(), 2 * 4 + 1);
    }
}

/// `rng` offers the three approved DRBG mechanisms, Hash_DRBG and HMAC_DRBG over SHA-256 and
/// SHA-512 and CTR_DRBG with its derivation function over each AES key length, each seeded from
/// the operating system, and refuses a hash for CTR_DRBG and a cipher for the others.
#[test]
fn rng_offers_hash_drbg_hmac_drbg_and_ctr_drbg() {
    let help = String::from_utf8(ok(run(&["rng", "--help"], b""))).unwrap();
    assert!(help.contains("--mechanism") && help.contains("HMAC_DRBG"), "{help}");
    assert!(help.contains("--cipher") && help.contains("CTR_DRBG"), "{help}");
    for mechanism in ["hash", "hmac"] {
        for hash in ["sha256", "sha512"] {
            let args = ["rng", "--len", "32", "--mechanism", mechanism, "--hash", hash, "-x"];
            let (a, b) = (ok(run(&args, b"")), ok(run(&args, b"")));
            assert_eq!(a.len(), 2 * 32 + 1, "rng --mechanism {mechanism} --hash {hash}");
            assert_ne!(a, b, "rng --mechanism {mechanism} --hash {hash}");
        }
    }
    for cipher in ["aes128", "aes192", "aes256"] {
        let args = ["rng", "--len", "32", "--mechanism", "ctr", "--cipher", cipher, "-x"];
        let (a, b) = (ok(run(&args, b"")), ok(run(&args, b"")));
        assert_eq!(a.len(), 2 * 32 + 1, "rng --mechanism ctr --cipher {cipher}");
        assert_ne!(a, b, "rng --mechanism ctr --cipher {cipher}");
    }
    assert_eq!(ok(run(&["rng", "--len", "32", "--mechanism", "ctr"], b"")).len(), 32);
    for args in [
        &["rng", "--len", "1", "--mechanism", "ctr", "--hash", "sha256"][..],
        &["rng", "--len", "1", "--mechanism", "hmac", "--cipher", "aes256"],
        &["rng", "--len", "1", "--cipher", "aes256"],
    ] {
        refused(run(args, b""), "--mechanism");
    }
    let out = run(&["rng", "--len", "1", "--mechanism", "dual-ec"], b"");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

/// `rng` has no `--seed-file`: a DRBG seeded from the caller's file repeats its stream.
#[test]
fn rng_takes_no_seed_file() {
    let out = run(&["rng", "--len", "16", "--seed-file", "seed.bin", "-x"], b"");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unexpected argument '--seed-file'"), "{stderr}");
    let help = String::from_utf8(ok(run(&["rng", "--help"], b""))).unwrap();
    assert!(!help.contains("seed-file"), "{help}");
    // Two runs from the operating system's entropy differ.
    assert_ne!(
        ok(run(&["rng", "--len", "16", "-x"], b"")),
        ok(run(&["rng", "--len", "16", "-x"], b""))
    );
}

/// IG C.H: AES-GCM encryption and GMAC generation draw their IV from the DRBG; a caller's IV is
/// taken for decryption and GMAC verification only.
#[test]
fn gcm_and_gmac_take_a_caller_iv_only_to_decrypt_or_verify() {
    let iv = "000000000000000000000000";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fips-cli-gcm-iv");
    std::fs::create_dir_all(&dir).unwrap();
    let iv_file = dir.join("iv");
    std::fs::write(&iv_file, [0u8; 12]).unwrap();
    let iv_file = iv_file.to_str().unwrap();
    let k16 = "000102030405060708090a0b0c0d0e0f";
    let k24 = "000102030405060708090a0b0c0d0e0f1011121314151617";
    let k32 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    for (cmd, key) in [("aes128-gcm", k16), ("aes192-gcm", k24), ("aes256-gcm", k32)] {
        refused(run(&[cmd, "-d", "encrypt", "--key", key, "--iv", iv], b"msg"), "IV");
        refused(run(&[cmd, "-d", "encrypt", "--key", key, "--iv-file", iv_file], b"msg"), "IV");
    }
    for (cmd, key) in [("aes128-gmac", k16), ("aes192-gmac", k24), ("aes256-gmac", k32)] {
        refused(run(&[cmd, "--key", key, "--iv", iv, "-x"], b"msg"), "IV");
        refused(run(&[cmd, "--key", key, "--iv-file", iv_file, "-x"], b"msg"), "IV");
    }

    // Help offers neither.
    let help = String::from_utf8(ok(run(&["aes128-gcm", "--help"], b""))).unwrap();
    assert!(
        help.contains("`encrypt` takes neither") && !help.contains("`encrypt` uses it"),
        "{help}"
    );
    let help = String::from_utf8(ok(run(&["aes128-gmac", "--help"], b""))).unwrap();
    assert!(!help.contains("with `--iv` only the tag is written"), "{help}");

    // The generated IV, given back with --iv, decrypts and verifies.
    let key = k16;
    let framed = ok(run(&["aes128-gcm", "-d", "encrypt", "--key", key], b"attack at dawn"));
    let (gen_iv, ct) = framed.split_at(12);
    let gen_iv: String = gen_iv.iter().map(|b| format!("{b:02x}")).collect();
    let pt = ok(run(&["aes128-gcm", "-d", "decrypt", "--key", key, "--iv", &gen_iv], ct));
    assert_eq!(pt, b"attack at dawn");

    let nonce_tag =
        String::from_utf8(ok(run(&["aes128-gmac", "--key", key, "-x"], b"msg"))).unwrap();
    let (nonce, tag) = nonce_tag.trim_end().split_at(24);
    let verify =
        |msg: &[u8]| run(&["aes128-gmac", "--key", key, "--iv", nonce, "--verify", tag], msg);
    assert!(verify(b"msg").status.success());
    assert!(!verify(b"another msg").status.success());
}

/// SP 800-232 Sec 4.3 R3: Ascon-AEAD128 encryption draws its nonce from the DRBG; a caller's
/// nonce is taken for decryption only.
#[test]
fn ascon_aead128_takes_a_caller_nonce_only_to_decrypt() {
    let key = "000102030405060708090a0b0c0d0e0f";
    let nonce = "101112131415161718191a1b1c1d1e1f";
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fips-cli-ascon-nonce");
    std::fs::create_dir_all(&dir).unwrap();
    let nonce_file = dir.join("nonce");
    std::fs::write(&nonce_file, [0x10u8; 16]).unwrap();
    let nonce_file = nonce_file.to_str().unwrap();
    for flags in [["--nonce", nonce], ["--iv", nonce], ["--nonce-file", nonce_file]] {
        let mut args = vec!["ascon-aead128", "-d", "encrypt", "--key", key];
        args.extend(flags);
        refused(run(&args, b"msg"), "nonce");
    }

    let help = String::from_utf8(ok(run(&["ascon-aead128", "--help"], b""))).unwrap();
    assert!(help.contains("Encrypt takes neither") && !help.contains("Hazardous"), "{help}");

    // The generated nonce, given back with --nonce, decrypts.
    let framed = ok(run(&["ascon-aead128", "-d", "encrypt", "--key", key], b"attack at dawn"));
    let (gen_nonce, ct) = framed.split_at(16);
    let gen_nonce: String = gen_nonce.iter().map(|b| format!("{b:02x}")).collect();
    let pt = ok(run(&["ascon-aead128", "-d", "decrypt", "--key", key, "--nonce", &gen_nonce], ct));
    assert_eq!(pt, b"attack at dawn");
    assert_eq!(ok(run(&["ascon-aead128", "-d", "decrypt", "--key", key], &framed)), pt);
}

#[test]
fn aes_round_trips_across_two_invocations() {
    let key = "000102030405060708090a0b0c0d0e0f";
    let ct = ok(run(&["aes128-gcm", "--direction", "encrypt", "--key", key], b"attack at dawn"));
    let pt = ok(run(&["aes128-gcm", "--direction", "decrypt", "--key", key], &ct));
    assert_eq!(pt, b"attack at dawn");
}

#[test]
fn ecdsa_signs_and_verifies_through_files() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fips-cli-ecdsa");
    std::fs::create_dir_all(&dir).unwrap();
    let (sk, pk, sig) = (dir.join("sk"), dir.join("pk"), dir.join("sig"));
    let path = |p: &PathBuf| p.to_str().unwrap().to_string();

    std::fs::write(&sk, ok(run(&["ecdsa-p256", "keygen"], b""))).unwrap();
    std::fs::write(&pk, ok(run(&["ecdsa-p256", "pk-from-sk"], &std::fs::read(&sk).unwrap())))
        .unwrap();
    std::fs::write(&sig, ok(run(&["ecdsa-p256", "sign", "--skfile", &path(&sk)], b"message")))
        .unwrap();
    let verify = |msg: &[u8]| {
        run(&["ecdsa-p256", "verify", "--pkfile", &path(&pk), "--sigfile", &path(&sig)], msg)
    };
    assert!(verify(b"message").status.success());
    assert!(!verify(b"another message").status.success());
}

/// Every service that is not approved, and the encoders, are unknown subcommands of the built
/// binary. That it offers nothing else, subcommand, argument or value, is the unit test
/// `the_surface_is_the_reviewed_one` in `src/main.rs`, which reads the clap definition the
/// binary is built from, against a reviewed allow-list.
#[test]
fn only_approved_subcommands_are_offered() {
    for command in [
        "sm2", "sm2-encryption", "sm3", "sm4-cbc", "sm4-kw", "hkdf-sm3", "hmac-sm3",
        "hkdf-ripemd160", "hmac-ripemd160", "ripemd160", "sha1", "aria128-cbc", "aria128-kw",
        "camellia128-cbc", "camellia128-kw", "chacha20", "chacha20-poly1305", "poly1305",
        "blake2b-512", "blake3", "argon2id", "aes128-gcm-siv", "aes256-gcm-siv", "tdes-cbc",
        "tdes-tkw", "tdes2-cbc", "eccdh-secp256k1", "ed25519", "ed448", "x25519", "x448",
        "mldsa-composite", "frodokem976-shake", "frodokem976-aes", "frodokem1344-shake",
        "frodokem1344-aes", "efrodokem976-shake", "efrodokem976-aes", "efrodokem1344-shake",
        "efrodokem1344-aes", "tls-client", "tls-server", "rsa-2048", "rsa-oaep-2048",
        "rsasve-2048", "kbkdf-counter", "kbkdf-kmac128", "tss1-011b", "hex-encode",
        "base64-encode",
    ] {
        let out = run(&[command], b"");
        assert!(!out.status.success(), "{command}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unrecognized subcommand"),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// A directory for one test's files, and a function that writes one and gives its path.
fn scratch(test: &str) -> impl Fn(&str, &[u8]) -> String {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    std::fs::create_dir_all(&dir).unwrap();
    move |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_string()
    }
}

fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "an odd number of hex digits");
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

/// A command's `-x` output as bytes.
fn hex_output(out: Output) -> Vec<u8> {
    unhex(String::from_utf8(ok(out)).unwrap().trim_end())
}

type Record = HashMap<String, String>;

/// The records of an ACVP sample file of bc-test-data's `pqc/crypto/<dir>`, each the
/// `name = value` lines of one block; the file must hold `count` of them.
fn acvp_records(dir: &str, file: &str, count: usize) -> Vec<Record> {
    let text = bc_test_data(&format!("pqc/crypto/{dir}"), file);
    let records: Vec<Record> = text
        .split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.split_once(" = "))
                .map(|(name, value)| (name.to_string(), value.trim_end().to_string()))
                .collect::<Record>()
        })
        .filter(|record| record.contains_key("tcId"))
        .collect();
    assert_eq!(records.len(), count, "{file}: expected {count} cases");
    records
}

/// The one record of `records` for `set` with this `tcId`.
fn record_of<'r>(records: &'r [Record], set: &str, tc_id: &str) -> &'r Record {
    let mut found = records.iter().filter(|r| r["parameterSet"] == set && r["tcId"] == tc_id);
    let record = found.next().unwrap_or_else(|| panic!("no {set} tcId {tc_id}"));
    assert!(found.next().is_none(), "two records for {set} tcId {tc_id}");
    record
}

/// The three ML-KEM parameter sets with FIPS 203 Table 3's key and ciphertext lengths.
const MLKEM_SETS: [(&str, usize, usize, usize); 3] =
    [("mlkem512", 1632, 800, 768), ("mlkem768", 2400, 1184, 1088), ("mlkem1024", 3168, 1568, 1568)];

/// Each ML-KEM parameter set, in processes of their own: a generated key pair is consistent,
/// and what `encaps` gives, `decaps` recovers, from the key and from its seed form's expansion.
#[test]
fn mlkem_encapsulates_and_decapsulates_through_files() {
    let file = scratch("fips-cli-mlkem");
    for (cmd, sk_len, pk_len, ct_len) in MLKEM_SETS {
        let sk = ok(run(&[cmd, "keygen"], b""));
        assert_eq!(sk.len(), sk_len, "{cmd}");
        assert_ne!(sk, ok(run(&[cmd, "keygen"], b"")), "{cmd}: a second key pair differs");
        let pk = ok(run(&[cmd, "pk-from-sk"], &sk));
        assert_eq!(pk.len(), pk_len, "{cmd}");
        let (sk, pk) = (file(&format!("{cmd}.sk"), &sk), file(&format!("{cmd}.pk"), &pk));
        ok(run(&[cmd, "check-consistency", "--skfile", &sk, "--pkfile", &pk], b""));

        let ct = file(&format!("{cmd}.ct"), b"");
        let ss = ok(run(&[cmd, "encaps", "--pkfile", &pk, "--ctfile", &ct], b""));
        assert_eq!(std::fs::read(&ct).unwrap().len(), ct_len, "{cmd}");
        assert_eq!(ok(run(&[cmd, "decaps", "--skfile", &sk, "--ctfile", &ct], b"")), ss, "{cmd}");
        // Another encapsulation to the same key gives another secret.
        assert_ne!(ok(run(&[cmd, "encaps", "--pkfile", &pk, "--ctfile", &ct], b"")), ss, "{cmd}");
    }
}

/// The ACVP ML-KEM-512 known answers through the commands: key generation from the seed
/// `d || z` (ML-KEM-keyGen.txt, tcId 1), and decapsulation (ML-KEM-encapDecap.txt, tcId 26).
#[test]
fn mlkem_gives_the_acvp_answers() {
    let file = scratch("fips-cli-mlkem-acvp");
    let records = acvp_records("mlkem", "ML-KEM-keyGen.txt", 75);
    let record = record_of(&records, "ML-KEM-512", "1");
    let seed = unhex(&format!("{}{}", record["d"], record["z"]));
    let dk = hex_output(run(&["mlkem512", "keygen-from-seed", "-x"], &seed));
    assert_eq!(dk, unhex(&record["dk"]));
    assert_eq!(hex_output(run(&["mlkem512", "pk-from-sk", "-x"], &dk)), unhex(&record["ek"]));

    let records = acvp_records("mlkem", "ML-KEM-encapDecap.txt", 105);
    let record = record_of(&records, "ML-KEM-512", "26");
    assert_eq!(record["function"], "decapsulation");
    let dk = file("dk", &unhex(&record["dk"]));
    let k = hex_output(run(&["mlkem512", "decaps", "--skfile", &dk, "-x"], &unhex(&record["c"])));
    assert_eq!(k, unhex(&record["k"]));
}

/// The three pairings of ML-KEM with HKDF: both sides derive one key, of the hash's length,
/// under one salt and additional input, and another under another.
#[test]
fn mlkem_hkdf_pairings_derive_one_key_on_both_sides() {
    let file = scratch("fips-cli-mlkem-hkdf");
    for (kem, cmd, key_len) in [
        ("mlkem512", "mlkem512-hkdf-sha256", 32),
        ("mlkem768", "mlkem768-hkdf-sha512", 64),
        ("mlkem1024", "mlkem1024-hkdf-sha512", 64),
    ] {
        let sk = ok(run(&[kem, "keygen"], b""));
        let pk = file(&format!("{cmd}.pk"), &ok(run(&[kem, "pk-from-sk"], &sk)));
        let sk = file(&format!("{cmd}.sk"), &sk);
        let ct = file(&format!("{cmd}.ct"), b"");
        let kdf = ["--salt", "000102030405060708090a0b0c0d0e0f", "--additional-input", "a0a1"];
        let key =
            ok(run(&[&[cmd, "encaps", "--pkfile", &pk, "--ctfile", &ct][..], &kdf].concat(), b""));
        assert_eq!(key.len(), key_len, "{cmd}");
        let decaps = |kdf: &[&str]| {
            ok(run(&[&[cmd, "decaps", "--skfile", &sk, "--ctfile", &ct][..], kdf].concat(), b""))
        };
        assert_eq!(decaps(&kdf), key, "{cmd}");
        assert_ne!(decaps(&[kdf[0], kdf[1], kdf[2], "a0a2"]), key, "{cmd}");
        // The plain KEM's actions are not the pairing's.
        let out = run(&[cmd, "keygen"], b"");
        assert_eq!(out.status.code(), Some(2), "{cmd} keygen");
    }
}

/// Each ML-DSA parameter set: a generated key signs, hedged and deterministic, pure and
/// pre-hashed, under a context, and the public key verifies each under its own form, message
/// and context only; and the external-mu interface gives a signature that verifies as an
/// ordinary one.
#[test]
fn mldsa_signs_and_verifies_through_files() {
    let file = scratch("fips-cli-mldsa");
    for (set, sk_len, pk_len, sig_len) in [
        ("mldsa44", 2560, 1312, 2420),
        ("mldsa65", 4032, 1952, 3309),
        ("mldsa87", 4896, 2592, 4627),
    ] {
        let hash_set = format!("hash-{set}");
        let sk = ok(run(&[set, "keygen"], b""));
        assert_eq!(sk.len(), sk_len, "{set}");
        let pk = ok(run(&[set, "pk-from-sk"], &sk));
        assert_eq!(pk.len(), pk_len, "{set}");
        let (sk, pk) = (file(&format!("{set}.sk"), &sk), file(&format!("{set}.pk"), &pk));
        ok(run(&[set, "check-consistency", "--skfile", &sk, "--pkfile", &pk], b""));
        let ctx = file("ctx", b"a context");

        let sign = |cmd: &str, extra: &[&str]| {
            ok(run(
                &[&[cmd, "sign", "--skfile", &sk, "--ctxfile", &ctx][..], extra].concat(),
                b"msg",
            ))
        };
        let verifies = |cmd: &str, sig: &[u8], extra: &[&str], msg: &[u8]| {
            let sig = file(&format!("{set}.sig"), sig);
            run(&[&[cmd, "verify", "--pkfile", &pk, "--sigfile", &sig][..], extra].concat(), msg)
                .status
                .success()
        };
        for cmd in [set, &hash_set] {
            let sig = sign(cmd, &[]);
            assert_eq!(sig.len(), sig_len, "{cmd}");
            assert_ne!(sign(cmd, &[]), sig, "{cmd}: hedged signatures differ");
            let deterministic = sign(cmd, &["--deterministic"]);
            assert_eq!(sign(cmd, &["--deterministic"]), deterministic, "{cmd}");
            for sig in [&sig, &deterministic] {
                assert!(verifies(cmd, sig, &["--ctxfile", &ctx], b"msg"), "{cmd}");
                assert!(!verifies(cmd, sig, &["--ctxfile", &ctx], b"another msg"), "{cmd}");
                assert!(!verifies(cmd, sig, &[], b"msg"), "{cmd}: without the context");
                let other = if cmd == set { &hash_set } else { set };
                assert!(!verifies(other, sig, &["--ctxfile", &ctx], b"msg"), "{cmd} as {other}");
            }
        }

        let mu = ok(run(&[set, "compute-mu", "--pkfile", &pk, "--ctxfile", &ctx], b"msg"));
        assert_eq!(mu.len(), 64, "{set}");
        let mu = file(&format!("{set}.mu"), &mu);
        let sig = ok(run(&[set, "sign-mu", "--skfile", &sk, "--mufile", &mu], b""));
        assert!(verifies(set, &sig, &["--ctxfile", &ctx], b"msg"), "{set}: sign-mu");
        let sig = file(&format!("{set}.mu.sig"), &sig);
        ok(run(&[set, "verify-mu", "--pkfile", &pk, "--sigfile", &sig, "--mufile", &mu], b""));
    }
}

/// The ACVP ML-DSA-44 known answers through the commands: key generation from the seed
/// (ML-DSA-keyGen.txt, tcId 1), with the seed then signing as the private key does, and a
/// deterministic HashML-DSA signature with SHAKE128 under a context
/// (ML-DSA-sigGen-preHash.txt, tcId 17).
#[test]
fn mldsa_gives_the_acvp_answers() {
    let file = scratch("fips-cli-mldsa-acvp");
    let records = acvp_records("mldsa", "ML-DSA-keyGen.txt", 75);
    let record = record_of(&records, "ML-DSA-44", "1");
    let seed = unhex(&record["seed"]);
    let sk = hex_output(run(&["mldsa44", "keygen-from-seed", "-x"], &seed));
    assert_eq!(sk, unhex(&record["sk"]));
    assert_eq!(hex_output(run(&["mldsa44", "pk-from-sk", "-x"], &sk)), unhex(&record["pk"]));
    let (seed, sk) = (file("seed", &seed), file("sk", &sk));
    let sign = |sk: &str| ok(run(&["mldsa44", "sign", "--skfile", sk, "--deterministic"], b"msg"));
    assert_eq!(sign(&seed), sign(&sk));

    let records = acvp_records("mldsa", "ML-DSA-sigGen-preHash.txt", 90);
    let record = record_of(&records, "ML-DSA-44", "17");
    assert_eq!((&*record["hashAlg"], &*record["deterministic"]), ("SHAKE-128", "true"));
    let sk = file("prehash.sk", &unhex(&record["sk"]));
    let ctx = file("prehash.ctx", &unhex(&record["context"]));
    let sig = hex_output(run(
        &[
            "hash-mldsa44", "sign", "--hash", "shake128", "--deterministic", "--skfile", &sk,
            "--ctxfile", &ctx, "-x",
        ],
        &unhex(&record["message"]),
    ));
    assert_eq!(sig, unhex(&record["signature"]));
}

/// The six fast SLH-DSA parameter sets: a generated key signs, hedged and deterministic, pure
/// and pre-hashed, and the public key verifies each under its own form and message only. The
/// six small-signature sets are held to the same code by `the_surface_is_the_reviewed_one`, and
/// take seconds a signature in a debug build.
#[test]
fn slhdsa_signs_and_verifies_through_files() {
    let file = scratch("fips-cli-slhdsa");
    // FIPS 205 Table 2: n, and the signature's length.
    for (set, n, sig_len) in [
        ("slhdsa-sha2-128f", 16, 17088),
        ("slhdsa-shake-128f", 16, 17088),
        ("slhdsa-sha2-192f", 24, 35664),
        ("slhdsa-shake-192f", 24, 35664),
        ("slhdsa-sha2-256f", 32, 49856),
        ("slhdsa-shake-256f", 32, 49856),
    ] {
        let hash_set = format!("hash-{set}");
        let sk = ok(run(&[set, "keygen"], b""));
        assert_eq!(sk.len(), 4 * n, "{set}");
        let pk = ok(run(&[set, "pk-from-sk"], &sk));
        assert_eq!(pk.len(), 2 * n, "{set}");
        let (sk, pk) = (file(&format!("{set}.sk"), &sk), file(&format!("{set}.pk"), &pk));
        ok(run(&[set, "check-consistency", "--skfile", &sk, "--pkfile", &pk], b""));

        let sign = |cmd: &str, extra: &[&str]| {
            ok(run(&[&[cmd, "sign", "--skfile", &sk][..], extra].concat(), b"msg"))
        };
        let verifies = |cmd: &str, sig: &[u8], msg: &[u8]| {
            let sig = file(&format!("{set}.sig"), sig);
            run(&[cmd, "verify", "--pkfile", &pk, "--sigfile", &sig], msg).status.success()
        };
        for cmd in [set, &hash_set] {
            let sig = sign(cmd, &[]);
            assert_eq!(sig.len(), sig_len, "{cmd}");
            assert_ne!(sign(cmd, &[]), sig, "{cmd}: hedged signatures differ");
            let deterministic = sign(cmd, &["--deterministic"]);
            assert_eq!(sign(cmd, &["--deterministic"]), deterministic, "{cmd}");
            for sig in [&sig, &deterministic] {
                assert!(verifies(cmd, sig, b"msg"), "{cmd}");
                assert!(!verifies(cmd, sig, b"another msg"), "{cmd}");
                let other = if cmd == set { &hash_set } else { set };
                assert!(!verifies(other, sig, b"msg"), "{cmd} as {other}");
            }
        }
    }
}

/// The ACVP SLH-DSA known answers through the commands: the public key of a private key
/// (SLH-DSA-keyGen.txt, tcId 1, SLH-DSA-SHA2-128s), and a deterministic HashSLH-DSA signature
/// with SHA-256 under a context (acvp/SLH-DSA-sigGen-preHash.txt, tcId 14, SLH-DSA-SHA2-128f).
#[test]
fn slhdsa_gives_the_acvp_answers() {
    let file = scratch("fips-cli-slhdsa-acvp");
    let records = acvp_records("slhdsa", "SLH-DSA-keyGen.txt", 120);
    let record = record_of(&records, "SLH-DSA-SHA2-128s", "1");
    let pk = hex_output(run(&["slhdsa-sha2-128s", "pk-from-sk", "-x"], &unhex(&record["sk"])));
    assert_eq!(pk, unhex(&record["pk"]));

    let records = acvp_records("slhdsa/acvp", "SLH-DSA-sigGen-preHash.txt", 72);
    let record = record_of(&records, "SLH-DSA-SHA2-128f", "14");
    assert_eq!((&*record["hashAlg"], &*record["deterministic"]), ("SHA2-256", "true"));
    let sk = file("prehash.sk", &unhex(&record["sk"]));
    let ctx = file("prehash.ctx", &unhex(&record["context"]));
    let sig = hex_output(run(
        &[
            "hash-slhdsa-sha2-128f", "sign", "--hash", "sha256", "--deterministic", "--skfile",
            &sk, "--ctxfile", &ctx, "-x",
        ],
        &unhex(&record["message"]),
    ));
    assert_eq!(sig, unhex(&record["signature"]));
}

/// The vectors of RFC 8554 and RFC 9858 through `hss` and `lms`: each verifies over its message
/// and is refused, as invalid, over another.
#[test]
fn hss_and_lms_verify_the_rfc_vectors() {
    let file = scratch("fips-cli-lms");
    for (cmd, vectors) in [("hss", lms_vectors::hss()), ("lms", lms_vectors::lms())] {
        for lms_vectors::Vector { name, pk, msg, sig } in vectors {
            let pk = file(&format!("{cmd}-{name}.pk"), &pk);
            let sig = file(&format!("{cmd}-{name}.sig"), &sig);
            let args = [cmd, "verify", "--pkfile", &pk, "--sigfile", &sig];
            assert_eq!(ok(run(&args, &msg)), b"Signature is valid.\n", "{cmd} {name}");
            refused(run(&args, &[&msg[..], &[0]].concat()), "the signature is invalid.");
        }
    }
}

/// An all-zero seed is refused wherever a seed is taken, with nothing written: by
/// `keygen-from-seed`, raw and in hex, and as the private key of each ML-KEM and ML-DSA action
/// that reads one. A seed that is not all zero is taken.
#[test]
fn an_all_zero_seed_is_refused() {
    const WHAT: &str = "the seed is all zero, which approved mode refuses";
    let file = scratch("fips-cli-zero-seed");
    let (zero_64, zero_32) = (file("zero-64", &[0u8; 64]), file("zero-32", &[0u8; 32]));

    for (cmd, ..) in MLKEM_SETS {
        refused(run(&[cmd, "keygen-from-seed"], &[0u8; 64]), WHAT);
        refused(run(&[cmd, "keygen-from-seed", "-x"], &[0u8; 64]), WHAT);
        refused(run(&[cmd, "keygen-from-seed", "--hex-input"], "00".repeat(64).as_bytes()), WHAT);
        refused(run(&[cmd, "keygen-from-seed", "--skfile", &zero_64], b""), WHAT);
        refused(run(&[cmd, "pk-from-sk"], &[0u8; 64]), WHAT);
    }
    // As the decapsulation key, against a ciphertext made for a key the command takes.
    let seed = [vec![0u8; 63], vec![1u8]].concat();
    let sk = ok(run(&["mlkem768", "keygen-from-seed"], &seed));
    let pk = file("mlkem768.pk", &ok(run(&["mlkem768", "pk-from-sk"], &seed)));
    let ct = file("mlkem768.ct", b"");
    let ss = ok(run(&["mlkem768", "encaps", "--pkfile", &pk, "--ctfile", &ct], b""));
    let sk = file("mlkem768.sk", &sk);
    assert_eq!(ok(run(&["mlkem768", "decaps", "--skfile", &sk, "--ctfile", &ct], b"")), ss);
    refused(run(&["mlkem768", "decaps", "--skfile", &zero_64, "--ctfile", &ct], b""), WHAT);
    refused(
        run(&["mlkem768-hkdf-sha512", "decaps", "--skfile", &zero_64, "--ctfile", &ct], b""),
        WHAT,
    );
    refused(
        run(&["mlkem768", "check-consistency", "--skfile", &zero_64, "--pkfile", &pk], b""),
        WHAT,
    );

    for set in ["mldsa44", "mldsa65", "mldsa87", "hash-mldsa65"] {
        refused(run(&[set, "keygen-from-seed"], &[0u8; 32]), WHAT);
        refused(run(&[set, "keygen-from-seed", "-x"], &[0u8; 32]), WHAT);
        refused(run(&[set, "keygen-from-seed", "--hex-input"], "00".repeat(32).as_bytes()), WHAT);
        refused(run(&[set, "pk-from-sk"], &[0u8; 32]), WHAT);
        refused(run(&[set, "sign", "--skfile", &zero_32], b"msg"), WHAT);
        refused(run(&[set, "sign", "--skfile", &zero_32, "--deterministic"], b"msg"), WHAT);
    }
    let mu = file("mu", &[7u8; 64]);
    refused(run(&["mldsa65", "sign-mu", "--skfile", &zero_32, "--mufile", &mu], b""), WHAT);
    let seed = [vec![0u8; 31], vec![1u8]].concat();
    let sk = file("mldsa65.seed", &seed);
    assert_eq!(ok(run(&["mldsa65", "sign", "--skfile", &sk], b"msg")).len(), 3309);
}

/// FIPS 204 Section 5.4 and FIPS 205 Section 10.2: a pre-hash weaker than the parameter set
/// is refused, signing and verifying, and the full CLI's `--allow-weak-hash`, which signs with
/// one all the same, is no argument here.
#[test]
fn a_pre_hash_weaker_than_the_parameter_set_is_refused_and_cannot_be_allowed() {
    let file = scratch("fips-cli-weak-pre-hash");
    for (set, cmd) in [
        ("mldsa65", "hash-mldsa65"),
        ("mldsa87", "hash-mldsa87"),
        ("slhdsa-sha2-192f", "hash-slhdsa-sha2-192f"),
        ("slhdsa-shake-256f", "hash-slhdsa-shake-256f"),
    ] {
        let sk = ok(run(&[set, "keygen"], b""));
        let pk = file(&format!("{set}.pk"), &ok(run(&[set, "pk-from-sk"], &sk)));
        let sk = file(&format!("{set}.sk"), &sk);
        let sig = file(&format!("{set}.sig"), &ok(run(&[cmd, "sign", "--skfile", &sk], b"msg")));
        for hash in ["sha256", "shake128"] {
            refused(run(&[cmd, "sign", "--skfile", &sk, "--hash", hash], b"msg"), "PreHashTooWeak");
            refused(
                run(&[cmd, "verify", "--pkfile", &pk, "--sigfile", &sig, "--hash", hash], b"msg"),
                "PreHashTooWeak",
            );
            let out =
                run(&[cmd, "sign", "--skfile", &sk, "--hash", hash, "--allow-weak-hash"], b"msg");
            assert_eq!(out.status.code(), Some(2), "{cmd}");
            assert!(out.stdout.is_empty(), "{cmd}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("unexpected argument '--allow-weak-hash'"), "{cmd}: {stderr}");
        }
        for help in ["--help", "-h"] {
            let help = String::from_utf8(ok(run(&[cmd, help], b""))).unwrap();
            assert!(help.contains("--hash") && !help.contains("weak-hash"), "{cmd}: {help}");
        }
    }
    // Where the hash is strong enough, it signs: the two 128-bit pre-hashes on a 128-bit set.
    let sk = file("mldsa44.sk", &ok(run(&["mldsa44", "keygen"], b"")));
    for hash in ["sha256", "shake128", "sha512", "shake256"] {
        ok(run(&["hash-mldsa44", "sign", "--skfile", &sk, "--hash", hash], b"msg"));
    }
}

/// ECC CDH offers the agreement and its key management, not the DHKEM that the full CLI's
/// `eccdh-p256` also does.
#[test]
fn eccdh_has_no_dhkem() {
    for command in ["eccdh-p256", "eccdh-p384", "eccdh-p521"] {
        for action in ["encaps", "decaps"] {
            let out = run(&[command, action], b"");
            assert_eq!(out.status.code(), Some(2), "{command} {action}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("invalid value"), "{command} {action}: {stderr}");
        }
        let out = run(&[command, "keygen", "--ctfile", "ct"], b"");
        assert_eq!(out.status.code(), Some(2), "{command} --ctfile");
        let help = String::from_utf8(ok(run(&[command, "--help"], b""))).unwrap();
        for word in ["DHKEM", "encaps", "decaps", "ctfile"] {
            assert!(!help.contains(word), "{command} --help: {help}");
        }
    }
    // The agreement itself, between two invocations' key pairs.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fips-cli-eccdh");
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_string()
    };
    let (sk_a, sk_b) =
        (ok(run(&["eccdh-p256", "keygen"], b"")), ok(run(&["eccdh-p256", "keygen"], b"")));
    let pk_a = file("pk_a", &ok(run(&["eccdh-p256", "pk-from-sk"], &sk_a)));
    let pk_b = file("pk_b", &ok(run(&["eccdh-p256", "pk-from-sk"], &sk_b)));
    let z_a = ok(run(&["eccdh-p256", "agree", "--pkfile", &pk_b], &sk_a));
    let z_b = ok(run(&["eccdh-p256", "agree", "--pkfile", &pk_a], &sk_b));
    assert_eq!(z_a.len(), 32);
    assert_eq!(z_a, z_b);
}

/// The program says it is the approved-mode one; `bouncycastle-fips`'s `approved-only` feature,
/// which `bc-rust` built in the same workspace has too, is in the toolchain record.
#[test]
fn fips_info_records_an_approved_mode_program() {
    let printed = String::from_utf8(ok(run(&["fips-info"], b""))).unwrap();
    assert!(printed.ends_with("\nprogram.approved-mode on\n"), "{printed}");
    let features = printed.lines().find(|l| l.starts_with("toolchain.features")).unwrap();
    let features: Vec<&str> = features.split_whitespace().skip(1).collect();
    assert!(features.contains(&"approved-only"), "{features:?}");
    // The module's `asm` feature, on by default here, and the hardware tiers it builds.
    assert_eq!(features.contains(&"asm"), cfg!(feature = "asm"), "{features:?}");
    let built = printed.lines().find(|l| l.starts_with("aes.engine-built ")).unwrap();
    let tiers = bouncycastle_fips::aes_engine::HARDWARE_TIERS;
    assert!(cfg!(feature = "asm") || tiers.is_empty());
    let expected: String = tiers.iter().flat_map(|tier| [" ", tier]).collect();
    assert_eq!(built, format!("aes.engine-built portable{expected}"));
    // Built without any of the FIPS cfgs, and the record says so.
    assert!(printed.contains("\ntoolchain.cfg.bouncycastle_fips_corrupt_kat off\n"), "{printed}");
    assert!(printed.contains("\ntoolchain.cfg.bouncycastle_fips_integrity off\n"), "{printed}");
    assert!(printed.contains("\ntoolchain.cfg.bouncycastle_fips_validated off\n"), "{printed}");
}

/// Built without the software integrity test, every start says so in one line on stderr, before
/// anything else and whatever the arguments, and stdout is the command's output alone.
#[test]
fn without_the_integrity_test_every_start_says_so_on_stderr() {
    // A command that succeeds: the notice is all of stderr, and stdout is the digest.
    let out = run(&["sha256", "-x"], b"abc");
    assert_eq!(stderr_after_notice(&out), "");
    assert_eq!(ok(out), b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n");
    for args in [&["--help"][..], &["--version"][..], &["fips-info"][..], &["fips-self-test"][..]] {
        let out = run(args, b"");
        assert_eq!(stderr_after_notice(&out), "", "{args:?}");
        assert!(!String::from_utf8_lossy(&ok(out)).contains("VALIDATED"), "{args:?}");
    }
    // A usage error and no arguments at all: the notice first, then clap's text.
    for args in [&["no-such-command"][..], &[][..]] {
        let out = run(args, b"");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(!stderr_after_notice(&out).contains("VALIDATED"), "{args:?}: said once");
    }
}

/// The approved-mode CLI has no failure hook: the full CLI's hidden flag is an unknown argument
/// here, rejected by clap.
#[test]
fn there_is_no_failure_hook() {
    let out = run(&["--fips-simulate-failure", "sha256"], b"abc");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unexpected argument '--fips-simulate-failure'"), "{stderr}");
}

#[test]
fn help_and_version_print() {
    let version = String::from_utf8(ok(run(&["--version"], b""))).unwrap();
    assert!(version.starts_with("bc-rust-fips "), "{version}");
    let help = String::from_utf8(ok(run(&["--help"], b""))).unwrap();
    assert!(help.starts_with("The approved-mode bc-rust"), "{help}");
}

/// The `self-test <algorithm>: <status>` lines of `fips-info`'s output, in order.
fn statuses(fips_info: &str) -> Vec<&str> {
    fips_info.lines().filter(|l| l.starts_with("self-test ")).collect()
}

/// Nothing runs at startup in a binary without the integrity tests: an invocation that uses no
/// gated algorithm leaves every self-test `NotRun`, but for the two that `fips-info` itself
/// uses, for the module HMAC it prints.
#[test]
fn no_self_test_runs_at_startup_without_the_integrity_test() {
    let printed = String::from_utf8(ok(run(&["fips-info"], b""))).unwrap();
    for line in statuses(&printed) {
        let used = ["self-test SHA-512: Passed", "self-test HMAC: Passed"];
        assert!(used.contains(&line) || line.ends_with(": NotRun"), "{line}");
    }
    assert_eq!(statuses(&printed).len(), 28, "{printed}");
    assert_eq!(printed.matches(": Passed\n").count(), 2, "{printed}");
}

/// A failed self-test: exit status 3, nothing on stdout, and the message naming `algorithm`
/// after whatever else the command wrote on stderr.
fn stopped_by_a_failed_self_test(out: &Output, algorithm: &str) {
    let stderr = stderr_after_notice(out);
    assert_eq!(out.status.code(), Some(SELF_TEST_FAILED), "{stderr}");
    assert!(out.stdout.is_empty(), "no output after a failure: {stderr}");
    let message = format!(
        "Error: FIPS 140-3 self-test failed: the module is in the error state since the \
         {algorithm} self-test failed\n\
         The command was stopped; every service of the module is refused in this process.\n"
    );
    assert!(stderr.ends_with(&message), "{stderr}");
}

/// A real self-test failure in the approved-mode binary, which has no hook to simulate one: a
/// fault-induction build (`--cfg 'bouncycastle_fips_corrupt_kat="aes"'`) has a wrong AES known
/// answer compiled in. No CAST runs at startup, so every command that does not use AES runs, as
/// do help, the version and a usage error; the first use of AES runs its CAST, which fails on
/// the comparison and stops the command with the exit status of a failed self-test.
#[test]
#[ignore = "builds the program again with --cfg bouncycastle_fips_corrupt_kat; CI runs it with -- --ignored"]
fn a_known_answer_mismatch_stops_the_first_command_that_uses_the_algorithm() {
    let program = fips_install::built_with_corrupt_kat("cli-fips", "bc-rust-fips", "", "aes");
    let run = |args: &[&str]| run_program(&program, args, b"abc");

    for args in [&["sha256"][..], &["sha3-256"][..], &["--help"][..], &["--version"][..]] {
        let out = run(args);
        assert_eq!(stderr_after_notice(&out), "", "{args:?}");
        assert!(!ok(out).is_empty(), "{args:?}");
    }
    assert_eq!(run(&["no-such-command"]).status.code(), Some(2));
    // `fips-info` says which build this is, and that the AES CAST has not run.
    let info = String::from_utf8(ok(run(&["fips-info"]))).unwrap();
    assert!(info.contains("\ntoolchain.cfg.bouncycastle_fips_corrupt_kat aes\n"), "{info}");
    assert!(info.contains("\nself-test AES: NotRun\n"), "{info}");

    // The first use of AES: its key is refused through a `Result`.
    let key = "000102030405060708090a0b0c0d0e0f";
    for args in [
        &["aes128-gcm", "--direction", "encrypt", "--key", key][..],
        &["aes128-cmac", "--key", key, "-x"][..],
    ] {
        stopped_by_a_failed_self_test(&run(args), "AES");
    }

    // A request refused on its arguments makes no key, so it is refused as in any build and
    // the AES CAST does not run for it.
    let iv = "000000000000000000000000";
    refused(run(&["aes128-gcm", "--direction", "encrypt", "--key", key, "--iv", iv]), "IV");
    refused(run(&["aes128-gmac", "--key", key, "--iv", iv, "-x"]), "IV");

    // On demand, the CAST reports the mismatch itself; every status then reads `Failed`.
    let out = run(&["fips-self-test"]);
    assert_eq!(out.status.code(), Some(SELF_TEST_FAILED));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("AES: Failed\n") && !stdout.contains("Passed"), "{stdout}");
    assert_eq!(
        stderr_after_notice(&out),
        "Error: FIPS 140-3 self-tests failed: the AES self-test produced a wrong answer\n"
    );
}

/// The same for an algorithm whose constructor returns no `Result`: with a wrong SHA-256 known
/// answer, the hash's constructor panics at its first use, and the command is stopped with the
/// exit status of a failed self-test all the same.
#[test]
#[ignore = "builds the program again with --cfg bouncycastle_fips_corrupt_kat; CI runs it with -- --ignored"]
fn a_known_answer_mismatch_in_a_hash_stops_the_command_with_the_same_status() {
    let program = fips_install::built_with_corrupt_kat("cli-fips", "bc-rust-fips", "", "sha256");
    let run = |args: &[&str]| run_program(&program, args, b"abc");

    for args in [&["sha512"][..], &["sha3-256"][..], &["--help"][..]] {
        assert!(!ok(run(args)).is_empty(), "{args:?}");
    }
    for args in [&["sha256"][..], &["sha224", "-x"][..]] {
        stopped_by_a_failed_self_test(&run(args), "SHA-256");
    }
}

/// The same for ML-KEM, ML-DSA and SLH-DSA, each in a build with its own known answer wrong: its
/// commands are stopped at their first use of it, key generation among them, and the other two
/// algorithms' run.
#[test]
#[ignore = "builds the program again with --cfg bouncycastle_fips_corrupt_kat; CI runs it with \
            -- --ignored"]
fn a_known_answer_mismatch_in_a_pqc_algorithm_stops_its_commands() {
    let commands = [
        ("mlkem", "ML-KEM", [&["mlkem512", "keygen"][..], &["mlkem1024", "keygen-from-seed"]]),
        ("mldsa", "ML-DSA", [&["mldsa44", "keygen"][..], &["hash-mldsa87", "keygen-from-seed"]]),
        (
            "slhdsa",
            "SLH-DSA",
            [&["slhdsa-sha2-128f", "keygen"][..], &["hash-slhdsa-shake-128f", "keygen"]],
        ),
    ];
    for (kat, algorithm, _) in commands {
        let program = fips_install::built_with_corrupt_kat("cli-fips", "bc-rust-fips", "", kat);
        // A seed of ML-KEM's length; ML-DSA's is its first half.
        let seed = [0x5au8; 64];
        let info = String::from_utf8(ok(run_program(&program, &["fips-info"], b""))).unwrap();
        assert!(info.contains(&format!("\nself-test {algorithm}: NotRun\n")), "{info}");
        for (other, _, args) in commands {
            for args in args {
                let stdin = if args[0].contains("mldsa") { &seed[..32] } else { &seed[..] };
                let out = run_program(&program, args, stdin);
                if other == kat {
                    stopped_by_a_failed_self_test(&out, algorithm);
                } else {
                    assert!(!ok(out).is_empty(), "{kat}: {args:?}");
                }
            }
        }
    }
}

/// The same for LMS, whose one self-test is for `hss` and `lms`: both are stopped, whether the
/// signature is good or is no signature. A key is decoded before the self-test is asked for,
/// and one that is malformed is refused as ever. SHA-256 and SLH-DSA run.
#[test]
#[ignore = "builds the program again with --cfg bouncycastle_fips_corrupt_kat; CI runs it with -- --ignored"]
fn a_known_answer_mismatch_in_lms_stops_hss_and_lms() {
    let program = fips_install::built_with_corrupt_kat("cli-fips", "bc-rust-fips", "", "lms");
    let file = scratch("fips-cli-lms-corrupt-kat");
    let no_sig = file("no.sig", b"");
    for (cmd, vectors) in [("hss", lms_vectors::hss()), ("lms", lms_vectors::lms())] {
        let lms_vectors::Vector { pk, msg, sig, .. } = &vectors[0];
        let short_pk = file(&format!("{cmd}-short.pk"), &pk[1..]);
        let pk = file(&format!("{cmd}.pk"), pk);
        let sig = file(&format!("{cmd}.sig"), sig);
        let verify = |pk: &str, sig: &str| {
            run_program(&program, &[cmd, "verify", "--pkfile", pk, "--sigfile", sig], msg)
        };
        stopped_by_a_failed_self_test(&verify(&pk, &sig), "LMS");
        stopped_by_a_failed_self_test(&verify(&pk, &no_sig), "LMS");
        refused(verify(&short_pk, &sig), "couldn't parse the input as a valid");
    }
    for args in [&["sha256"][..], &["slhdsa-sha2-128f", "keygen"]] {
        assert!(!ok(run_program(&program, args, b"abc")).is_empty(), "{args:?}");
    }
}

/// The same for PBKDF2: with a wrong known answer, `pbkdf2` and `scrypt`, which waits for
/// PBKDF2's self-test, are stopped, after HMAC, whose own self-test passes, has run.
#[test]
#[ignore = "builds the program again with --cfg bouncycastle_fips_corrupt_kat; CI runs it with -- --ignored"]
fn a_known_answer_mismatch_in_pbkdf2_stops_pbkdf2_and_scrypt() {
    let program = fips_install::built_with_corrupt_kat("cli-fips", "bc-rust-fips", "", "pbkdf2");
    let run = |args: &[&str]| run_program(&program, args, PASSWORD_14);

    assert!(!ok(run(&["hmac-sha256", "--key", SALT_16, "-x"])).is_empty());
    for args in [
        &["pbkdf2", "--prf", "hmac-sha256", "--salt", SALT_16, "-c", "2", "--len", "32", "-x"][..],
        &["pbkdf2", "--prf", "hmac-sha3-512", "--salt", SALT_16, "-c", "2", "--len", "32"],
        &["scrypt", "-n", "4", "--salt", SALT_16, "--len", "32", "-x"],
    ] {
        stopped_by_a_failed_self_test(&run(args), "PBKDF2");
    }
    // A request refused on its lengths derives nothing, and the CAST does not run for it.
    let short = ["pbkdf2", "--prf", "hmac-sha256", "--salt", SALT_15, "-c", "2", "--len", "32"];
    refused(run(&short), "128 bits");
}

/// With `--cfg bouncycastle_fips_integrity`: no command runs, not even help, until the binary
/// HMAC is written; every command runs after; and none runs once the binary has changed.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "builds the program again with --cfg bouncycastle_fips_integrity; CI runs it with -- --ignored"]
fn with_the_integrity_test_only_an_installed_unchanged_binary_runs() {
    use bouncycastle_fips_image::{SLOT_MAGIC_LEN, find_slot};
    use fips_install::{built_with_integrity, copy_of, flip_byte, installed};

    let built = built_with_integrity("cli-fips", "bc-rust-fips", "");
    let empty = copy_of(built, "empty-slot");
    for args in [
        &["sha256"][..],
        &["aes128-gcm", "--direction", "encrypt"][..],
        &["fips-info"][..],
        // The global options are flags, so the first argument that is not one is the command.
        &["--hex-input", "fips-info"][..],
        &["--help"][..],
        &["--version"][..],
        &["no-such-command"][..],
        &[][..],
    ] {
        let out = run_program(&empty, args, b"abc");
        assert_eq!(out.status.code(), Some(SELF_TEST_FAILED), "{args:?}");
        // `fips-info` alone writes something: the lines that need no service of the module.
        if args.last() == Some(&"fips-info") {
            fips_install::assert_fips_info_of_a_failed_module(&out.stdout);
            let info = String::from_utf8_lossy(&out.stdout);
            assert!(info.contains("\nself-test software integrity: Failed\n"), "{info}");
        } else {
            assert!(out.stdout.is_empty(), "{args:?}: no output after a failure");
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                "FIPS 140-3 pre-operational self-tests failed: the FIPS 140-3 software \
                 integrity test failed"
            ),
            "{args:?}: {stderr}"
        );
        // The installer the message names is the one that writes this format.
        assert!(
            stderr.contains("--example install_integrity_hmac -- <program>"),
            "{args:?}: {stderr}"
        );
        // It has the test, so it does not say that it has none.
        assert!(!stderr.contains("VALIDATED"), "{args:?}: {stderr}");
    }

    let program = installed(built, "installed");
    let quiet = run_program(&program, &["sha256"], b"abc");
    assert!(quiet.status.success() && quiet.stderr.is_empty(), "the installed binary says nothing");
    let out = String::from_utf8(ok(run_program(&program, &["fips-self-test"], b""))).unwrap();
    assert!(
        out.starts_with(
            "SHA-1: Passed\nSHA-256: Passed\nSHA-512: Passed\nHMAC: Passed\nsoftware integrity: Passed\n"
        ),
        "{out}"
    );
    assert!(!out.contains("not compiled in"), "{out}");
    let info = String::from_utf8(ok(run_program(&program, &["fips-info"], b""))).unwrap();
    assert!(info.contains("\ntoolchain.cfg.bouncycastle_fips_integrity on\n"), "{info}");
    // Startup ran the integrity test and the two CASTs it is built on, and no other.
    for line in statuses(&info) {
        let pre_operational = [
            "self-test SHA-512: Passed",
            "self-test HMAC: Passed",
            "self-test software integrity: Passed",
        ];
        assert!(pre_operational.contains(&line) || line.ends_with(": NotRun"), "{line}");
    }
    assert_eq!(info.matches(": Passed\n").count(), 3, "{info}");
    // Help and the version need nothing more, and say nothing on stderr.
    for args in [&["--help"][..], &["--version"][..]] {
        let out = run_program(&program, args, b"");
        assert!(out.stderr.is_empty(), "{args:?}");
        ok(out);
    }

    // The last byte of the file changed, which is in no segment and which the loader never
    // maps: the test covers the whole file, so the program no longer runs.
    let image = std::fs::read(&program).unwrap();
    flip_byte(&program, image.len() - 1);
    let out = run_program(&program, &["sha256"], b"abc");
    assert_eq!(out.status.code(), Some(SELF_TEST_FAILED));
    assert!(out.stdout.is_empty());
    flip_byte(&program, image.len() - 1);
    ok(run_program(&program, &["sha256"], b"abc"));

    // One byte of the written value changed: the program no longer runs.
    let slot = find_slot(&image).unwrap() as usize;
    flip_byte(&program, slot + SLOT_MAGIC_LEN);
    let out = run_program(&program, &["sha256"], b"abc");
    assert_eq!(out.status.code(), Some(SELF_TEST_FAILED));
    assert!(out.stdout.is_empty());
    // The tampered binary's `fips-info` still says what it is, and that it has failed.
    let out = run_program(&program, &["fips-info"], b"");
    assert_eq!(out.status.code(), Some(SELF_TEST_FAILED));
    fips_install::assert_fips_info_of_a_failed_module(&out.stdout);
    let info = String::from_utf8_lossy(&out.stdout);
    assert!(info.contains("\ntoolchain.cfg.bouncycastle_fips_integrity on\n"), "{info}");
    assert!(info.contains("\nprogram.approved-mode on\n"), "{info}");
}
