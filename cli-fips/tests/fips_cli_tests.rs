//! The approved-mode `bc-rust-fips`: it runs the pre-operational self-tests before anything else,
//! and each CAST at the first use of its algorithm, offers only the
//! subcommands, and the actions of them, that are approved services of the FIPS module, gives the
//! library's answers through them, and has no failure hook. Built with the software integrity test
//! (`--cfg bouncycastle_fips_integrity`), it refuses to run until its binary HMAC is written.
//!
//! The tests of a program built with a `cfg` build `bc-rust-fips` again, so they are
//! `#[ignore]`d: `cargo test -p cli-fips --test fips_cli_tests -- --ignored` runs them.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

#[path = "../../cli/tests/common/fips_install.rs"]
mod fips_install;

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
     build it with that cfg and write its value with `cargo run -p bouncycastle-fips --example \
     install_integrity_hmac -- <program>` in a bc-rust checkout (`cargo bc-fips install \
     <program>` does not write this format yet)\n";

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
         one-step KDF: Passed\nANSI X9.63 KDF: Passed\nHash_DRBG: Passed\nECDSA: Passed\n\
         ECC CDH: Passed\nSLH-DSA: Passed\nML-KEM: Passed\n\
         ML-KEM (low-memory): Passed\nML-DSA: Passed\nML-DSA (low-memory): Passed\n"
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
        "blake2b-512", "blake3", "aes128-gcm-siv", "aes256-gcm-siv", "tdes-cbc", "tdes-tkw",
        "tdes2-cbc", "eccdh-secp256k1", "ed25519", "ed448", "x25519", "x448", "mlkem512",
        "mlkem512-hkdf-sha256", "mldsa44", "hash-mldsa44", "slhdsa-sha2-128s", "rsa-2048",
        "rsa-oaep-2048", "rsasve-2048", "pbkdf2", "scrypt", "kbkdf-counter", "kbkdf-kmac128",
        "tss1-011b", "hex-encode", "base64-encode",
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
    assert_eq!(statuses(&printed).len(), 20, "{printed}");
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
