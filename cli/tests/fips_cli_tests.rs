//! The cli's `fips` feature: the pre-operational self-tests every invocation runs first, and no
//! other, and the `fips-self-test` and `fips-info` subcommands. Run with
//! `cargo test -p cli --features fips`;
//! without the feature only the checks that the subcommands do not exist run. The tests of a
//! module that has failed before a command starts need the hidden `--fips-simulate-failure` flag, which only
//! `cargo test -p cli --features fips-failure-hook` builds in; a `fips` build without it is
//! checked not to have the flag.
//!
//! The software integrity test is a `cfg`, not a feature, so the tests of it build their own
//! `bc-rust` with `--cfg bouncycastle_fips_integrity` (`common/fips_install.rs`).
//! That is a second build of the CLI, so they are `#[ignore]`d:
//! `cargo test -p cli --features fips --test fips_cli_tests -- --ignored` runs them.

use std::path::Path;
use std::process::{Command, Output, Stdio};

/// The `bc-rust` under test, as built.
const BC_RUST: &str = env!("CARGO_BIN_EXE_bc-rust");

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
            child => break child.expect("failed to spawn bc-rust"),
        }
    };
    // A command that exits before reading stdin closes the pipe; that is not a test failure.
    let _ = child.stdin.as_mut().expect("stdin piped").write_all(stdin_bytes);
    child.wait_with_output().expect("failed to wait for bc-rust")
}

/// Runs the `bc-rust` under test.
fn run(args: &[&str], stdin_bytes: &[u8]) -> Output {
    run_program(Path::new(BC_RUST), args, stdin_bytes)
}

#[cfg(not(feature = "fips"))]
#[test]
fn without_the_feature_there_are_no_fips_commands() {
    for command in ["fips-self-test", "fips-info"] {
        let out = run(&[command], b"");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("unrecognized subcommand"));
    }
    let out = run(&["--fips-simulate-failure", "sha256"], b"abc");
    assert_eq!(out.status.code(), Some(2), "the hook is an unknown argument");
}

/// The `self-test <algorithm>: <status>` lines of `fips-info`'s output, in order.
#[cfg(feature = "fips")]
fn statuses(fips_info: &str) -> Vec<&str> {
    fips_info.lines().filter(|l| l.starts_with("self-test ")).collect()
}

#[cfg(feature = "fips")]
#[path = "common/fips_install.rs"]
mod fips_install;

#[cfg(feature = "fips")]
#[path = "../../crypto/fips/tests/common/module_lock.rs"]
mod module_lock;

#[cfg(feature = "fips")]
mod fips {
    use super::{BC_RUST, run, run_program};
    use bouncycastle::core::traits::HashOneShot;
    use bouncycastle::digest::sha2::SHA256;
    use std::path::Path;
    use std::process::{Command, Stdio};

    /// The exit status of an invocation stopped by a failed self-test.
    const SELF_TEST_FAILED: i32 = 3;

    #[test]
    fn self_test_command_reports_every_algorithm_passed() {
        let out = run(&["fips-self-test"], b"");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        // In the order they run (bouncycastle_fips::SELF_TESTED); this build has neither
        // integrity test, and says so of the software integrity test.
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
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
    /// status 0, as it does every other command. The read end is closed before the command
    /// starts, so its first write fails.
    #[test]
    fn a_closed_stdout_ends_the_fips_commands_quietly() {
        for command in ["fips-info", "fips-self-test"] {
            let (reader, writer) = std::io::pipe().expect("a pipe");
            drop(reader);
            let out = Command::new(BC_RUST)
                .arg(command)
                .stdin(Stdio::null())
                .stdout(writer)
                .stderr(Stdio::piped())
                .output()
                .expect("failed to run bc-rust");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!((out.status.code(), &*stderr), (Some(0), ""), "{command}");
        }
    }

    /// `fips-info` prints the module table, the module HMAC, the external crates and the
    /// toolchain record that the library embeds, then that this is not the approved-mode
    /// program, and the table, module HMAC and external crates are what the independent
    /// script computes over this checkout and the workspace's `Cargo.lock`, which built this
    /// `bc-rust`, trimmed to the module alone (see crypto/fips/tests/common/module_lock.rs: the
    /// whole lock lists optional edges that only other members' dev-dependencies turn on).
    /// Needs `python3` on the `PATH`, and fails without it rather than pass untested.
    #[test]
    fn fips_info_agrees_with_the_library_and_the_independent_script() {
        let out = run(&["fips-info"], b"");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let printed = String::from_utf8(out.stdout).unwrap();
        let (pin, record) = printed.split_at(printed.find("toolchain.").unwrap());

        // The library's own rendering of what this process embeds, the self-tests' statuses, the
        // AES engine of this machine under this environment, and the program's line.
        let info = bouncycastle_fips::module_info().expect("HMAC-SHA-512 passes its self-test");
        let statuses = super::statuses(&printed).join("\n");
        let engine = bouncycastle_fips::aes_engine::engine_name();
        let refusal = match bouncycastle_fips::aes_engine::engine_refusal() {
            Some(refusal) => format!("aes.engine-refusal {refusal}\n"),
            None => String::new(),
        };
        let tiers = bouncycastle_fips::aes_engine::HARDWARE_TIERS;
        let built: String = tiers.iter().flat_map(|tier| [" ", tier]).collect();
        assert_eq!(
            printed,
            format!(
                "{info}{statuses}\naes.engine {engine}\n{refusal}aes.engine-built portable{built}\n\
                 program.approved-mode off\n"
            )
        );
        assert!(record.contains("toolchain.rustc "), "{record}");
        // This `bc-rust` is built without any of the FIPS cfgs, and the record says so.
        assert!(record.contains("\ntoolchain.cfg.bouncycastle_fips_integrity off\n"), "{record}");
        assert!(record.contains("\ntoolchain.cfg.bouncycastle_fips_validated off\n"), "{record}");
        assert!(record.contains("\ntoolchain.cfg.bouncycastle_fips_corrupt_kat off\n"), "{record}");

        let mut cmd = Command::new("python3");
        cmd.arg("-I").arg(super::fips_install::repo().join("dev_scripts/fips_module_hmac.py"));
        let lock_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fips-cli-tests-lock");
        let lock = super::module_lock::module_lock(&super::fips_install::repo(), &lock_dir);
        cmd.arg("--lock").arg(lock);
        for entry in bouncycastle_fips::module_table()
            .iter()
            .filter(|e| e.package.starts_with("bouncycastle-"))
        {
            let name = entry.package.strip_prefix("bouncycastle-").unwrap();
            cmd.arg(super::fips_install::repo().join("crypto").join(name));
        }
        let script = cmd.output().unwrap_or_else(|e| {
            panic!(
                "python3 could not be run ({e}): this test needs python3 on the PATH to check \
                 fips-info against dev_scripts/fips_module_hmac.py"
            )
        });
        assert!(script.status.success(), "{}", String::from_utf8_lossy(&script.stderr));
        assert_eq!(String::from_utf8(script.stdout).unwrap(), pin);
    }

    /// Nothing runs at startup in a binary without the integrity tests: an invocation that
    /// uses no gated algorithm leaves every self-test `NotRun`, but for the two that
    /// `fips-info` itself uses, for the module HMAC it prints.
    #[test]
    fn no_self_test_runs_at_startup_without_the_integrity_test() {
        let out = run(&["fips-info"], b"");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let printed = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            super::statuses(&printed),
            [
                "self-test SHA-1: NotRun",
                "self-test SHA-256: NotRun",
                "self-test SHA-512: Passed",
                "self-test HMAC: Passed",
                "self-test SHA-3: NotRun",
                "self-test AES: NotRun",
                "self-test Triple-DES: NotRun",
                "self-test Ascon-Hash256: NotRun",
                "self-test Ascon-AEAD128: NotRun",
                "self-test HKDF: NotRun",
                "self-test one-step KDF: NotRun",
                "self-test ANSI X9.63 KDF: NotRun",
                "self-test PBKDF2: NotRun",
                "self-test KBKDF: NotRun",
                "self-test Hash_DRBG: NotRun",
                "self-test HMAC_DRBG: NotRun",
                "self-test CTR_DRBG: NotRun",
                "self-test ECDSA: NotRun",
                "self-test Ed25519: NotRun",
                "self-test Ed448: NotRun",
                "self-test ECC CDH: NotRun",
                "self-test RSA: NotRun",
                "self-test SLH-DSA: NotRun",
                "self-test LMS: NotRun",
                "self-test ML-KEM: NotRun",
                "self-test ML-KEM (low-memory): NotRun",
                "self-test ML-DSA: NotRun",
                "self-test ML-DSA (low-memory): NotRun",
            ]
        );
    }

    /// Under a `BC_AES_ENGINE` that names no engine, each way AES is reached names the cause.
    #[test]
    fn a_bad_aes_engine_variable_is_named_wherever_aes_is_refused() {
        let run = |args: &[&str]| {
            std::process::Command::new(super::BC_RUST)
                .args(args)
                .env("BC_AES_ENGINE", "no-such-engine")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("failed to run bc-rust")
        };
        let key = "000102030405060708090a0b0c0d0e0f";
        let out = run(&["aes128-gcm", "--direction", "encrypt", "--key", key]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(stderr.contains("BC_AES_ENGINE"), "{stderr}");

        let out = run(&["fips-self-test"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{stderr}");
        assert!(stderr.contains("the AES self-test produced a wrong answer: "), "{stderr}");
        assert!(stderr.contains("BC_AES_ENGINE"), "{stderr}");

        let out = run(&["fips-info"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(
            stdout.contains("\naes.engine unavailable\naes.engine-refusal AES cannot"),
            "{stdout}"
        );
        // Another algorithm is untouched, and its own failure is not put down to the variable.
        let out = run(&["sha256"]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let out = run(&["sm4-cbc", "--direction", "encrypt", "--key", "zz"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(stderr.starts_with("Error: "), "{stderr}");
        assert!(!stderr.contains("BC_AES_ENGINE"), "{stderr}");
    }

    #[test]
    fn gated_commands_run_their_self_tests_at_first_use() {
        let expected = SHA256::hash(b"abc");
        let out = run(&["sha256"], b"abc");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        // The raw digest, then the newline the command ends its output with.
        assert_eq!(out.stdout.strip_suffix(b"\n"), Some(expected.as_slice()));

        // AES: an encrypt/decrypt round trip through two invocations.
        let key = "000102030405060708090a0b0c0d0e0f";
        let ct = run(&["aes128-gcm", "--direction", "encrypt", "--key", key], b"attack at dawn");
        assert!(ct.status.success(), "{}", String::from_utf8_lossy(&ct.stderr));
        let pt = run(&["aes128-gcm", "--direction", "decrypt", "--key", key], &ct.stdout);
        assert!(pt.status.success(), "{}", String::from_utf8_lossy(&pt.stderr));
        assert_eq!(pt.stdout, b"attack at dawn");

        // ML-KEM, ML-DSA and SLH-DSA: key generation, with its pair-wise consistency test.
        for (args, sk_len) in [
            (["mlkem512", "keygen"], 1632),
            (["mldsa44", "keygen"], 2560),
            (["slhdsa-sha2-128f", "keygen"], 64),
        ] {
            let sk = run(&args, b"");
            assert!(sk.status.success(), "{}", String::from_utf8_lossy(&sk.stderr));
            assert_eq!(sk.stdout.len(), sk_len, "{args:?}");
        }
    }

    /// An ordinary `fips` build has no failure hook: the flag is an unknown argument, rejected
    /// by clap, wherever it is, and nothing fails.
    #[cfg(not(feature = "fips-failure-hook"))]
    #[test]
    fn an_ordinary_fips_build_has_no_failure_hook() {
        for args in
            [&["--fips-simulate-failure", "sha256"][..], &["sha256", "--fips-simulate-failure"][..]]
        {
            let out = run(args, b"abc");
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert!(out.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("unexpected argument '--fips-simulate-failure'"),
                "{args:?}: {stderr}"
            );
        }
        let out = run(&["sha256"], b"abc");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[cfg(feature = "fips-failure-hook")]
    #[test]
    fn a_failed_module_runs_no_command_and_exits_non_zero() {
        for args in [
            &["--fips-simulate-failure", "sha256"][..],
            &["--fips-simulate-failure", "fips-self-test"][..],
            // So does a non-approved service: nothing runs after a failure.
            &["--fips-simulate-failure", "sm3"][..],
            &["--fips-simulate-failure", "ed25519", "keygen"][..],
            &["--fips-simulate-failure", "x25519", "keygen"][..],
            &["--fips-simulate-failure", "mlkem512", "keygen"][..],
            &["--fips-simulate-failure", "mldsa44", "keygen"][..],
            &["--fips-simulate-failure", "slhdsa-sha2-128f", "keygen"][..],
            &["--fips-simulate-failure", "hss", "verify"][..],
            &["--fips-simulate-failure", "lms", "verify"][..],
            // Found before clap parses the arguments, wherever it is.
            &["sha256", "--fips-simulate-failure"][..],
            &["--fips-simulate-failure", "--help"][..],
            &["--fips-simulate-failure", "no-such-command"][..],
            // The one command that writes something: its lines that need no service.
            &["--fips-simulate-failure", "fips-info"][..],
        ] {
            let out = run(args, b"abc");
            assert_eq!(out.status.code(), Some(SELF_TEST_FAILED), "{args:?}");
            if args.contains(&"fips-info") {
                super::fips_install::assert_fips_info_of_a_failed_module(&out.stdout);
            } else {
                assert!(out.stdout.is_empty(), "{args:?}: no output after a failure");
            }
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains(
                    "FIPS 140-3 pre-operational self-tests failed: the module is in the error \
                     state since the AES self-test failed"
                ),
                "{args:?}: {stderr}"
            );
        }
    }

    /// After `--`, the flag is not the hook: startup passes and clap rejects the argument.
    #[cfg(feature = "fips-failure-hook")]
    #[test]
    fn the_failure_hook_is_not_looked_for_after_a_double_dash() {
        let out = run(&["sha256", "--", "--fips-simulate-failure"], b"abc");
        assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[cfg(feature = "fips-failure-hook")]
    #[test]
    fn the_failure_hook_is_not_listed() {
        let out = run(&["--help"], b"");
        assert!(out.status.success());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("simulate"));
    }

    /// The `bc-rust` under test has no integrity test: it runs as built.
    #[test]
    fn without_the_integrity_cfg_the_binary_runs_as_built() {
        let out = run_program(Path::new(BC_RUST), &["sha256"], b"abc");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    /// With `--cfg bouncycastle_fips_integrity`: no command runs until the binary HMAC is
    /// written, every command runs after, and none runs once a byte of the file has changed,
    /// in a read-only segment or in none.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "builds the program again with --cfg bouncycastle_fips_integrity; CI runs it with -- --ignored"]
    fn with_the_integrity_test_only_an_installed_unchanged_binary_runs() {
        use super::fips_install::{built_with_integrity, copy_of, flip_byte, installed};
        use bouncycastle_fips_image::read_only_segments;

        let built = built_with_integrity("cli", "bc-rust", "fips");
        assert_integrity_refusal(&copy_of(built, "empty-slot"));

        let program = installed(built, "installed");
        let out = run_program(&program, &["fips-self-test"], b"");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8_lossy(&out.stdout).contains("software integrity: Passed\n"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("not compiled in"));
        let out = run_program(&program, &["fips-info"], b"");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let info = String::from_utf8_lossy(&out.stdout);
        assert!(info.contains("\ntoolchain.cfg.bouncycastle_fips_integrity on\n"), "{info}");
        // Startup ran the integrity test and the two CASTs it is built on, and no other.
        for line in super::statuses(&info) {
            let pre_operational = [
                "self-test SHA-512: Passed",
                "self-test HMAC: Passed",
                "self-test software integrity: Passed",
            ];
            assert!(pre_operational.contains(&line) || line.ends_with(": NotRun"), "{line}");
        }
        assert_eq!(info.matches(": Passed\n").count(), 3, "{info}");
        // Help and the version need nothing more.
        for args in [&["--help"][..], &["--version"][..]] {
            let out = run_program(&program, args, b"");
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        }

        // One byte of a read-only segment changed: data, the text of `fips-info`'s help, so
        // that the program gets as far as the test and reports it rather than crashing on a
        // changed instruction.
        let image = std::fs::read(&program).unwrap();
        let needle = b"and with dev_scripts/fips_module_hmac.py";
        let at = image.windows(needle.len()).position(|w| w == needle).expect("the help text");
        let segments = read_only_segments(&image).unwrap();
        let at64 = at as u64;
        assert!(segments.as_slice().iter().any(|s| s.offset <= at64 && at64 < s.offset + s.filesz));
        flip_byte(&program, at);
        assert_integrity_refusal(&program);
        // The same file with the byte back runs.
        flip_byte(&program, at);
        let out = run_program(&program, &["sha256"], b"abc");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        // The last byte of the file, which the loader maps nowhere (the section header table):
        // the program would run exactly as before, and the test covers the whole file. The
        // segments the loader writes to are `two_consumers_tests`' in `bouncycastle-fips`.
        let last = image.len() - 1;
        assert!(segments.as_slice().iter().all(|s| s.offset + s.filesz <= last as u64));
        flip_byte(&program, last);
        assert_integrity_refusal(&program);
        flip_byte(&program, last);
        let out = run_program(&program, &["sha256"], b"abc");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    /// The shipped installer writes no value into a program without the test marker: one built
    /// without the integrity test, and one that has the slot and not the marker, as a program
    /// that took the slot from `bouncycastle-fips-image` without `bouncycastle-digest`'s `fips`
    /// would be.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "builds the program again with --cfg bouncycastle_fips_integrity; CI runs it with -- --ignored"]
    fn the_installer_refuses_a_program_without_the_test_marker() {
        use super::fips_install::{built_with_integrity, copy_of, flip_byte, install};
        use bouncycastle_fips_image::{find_slot, find_test_marker};

        // The `bc-rust` under test: `fips`, no integrity cfg, so neither marker nor slot.
        let plain = copy_of(Path::new(BC_RUST), "no-marker-plain");
        let before = std::fs::read(&plain).unwrap();
        let refusal = install(&plain).unwrap_err();
        assert!(refusal.contains("NoTestMarker"), "{refusal}");
        assert_eq!(std::fs::read(&plain).unwrap(), before, "nothing was written");

        // Built with the test, then the marker spoiled: a slot alone.
        let slot_alone = copy_of(built_with_integrity("cli", "bc-rust", "fips"), "no-marker-slot");
        let image = std::fs::read(&slot_alone).unwrap();
        let marker = find_test_marker(&image).expect("built with the test") as usize;
        flip_byte(&slot_alone, marker);
        let before = std::fs::read(&slot_alone).unwrap();
        assert!(find_slot(&before).is_ok());
        let refusal = install(&slot_alone).unwrap_err();
        assert!(refusal.contains("NoTestMarker"), "{refusal}");
        assert_eq!(std::fs::read(&slot_alone).unwrap(), before, "nothing was written");
        // With the marker back it installs and runs.
        flip_byte(&slot_alone, marker);
        install(&slot_alone).unwrap();
        let out = run_program(&slot_alone, &["sha256"], b"abc");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    /// Asserts that `program` ran no command and reported a failed integrity test. The test
    /// comes before argument parsing, so help, the version and a usage error are refused too;
    /// `fips-info` alone writes something, the lines that need no service of the module.
    #[cfg(target_os = "linux")]
    fn assert_integrity_refusal(program: &Path) {
        for args in [
            &["sha256"][..],
            &["sm3"][..],
            &["fips-info"][..],
            // The global options are flags, so the first argument that is not one is the command.
            &["--hex-input", "fips-info"][..],
            &["--help"][..],
            &["--version"][..],
            &["no-such-command"][..],
        ] {
            let out = run_program(program, args, b"abc");
            assert_eq!(out.status.code(), Some(SELF_TEST_FAILED), "{args:?}");
            if args.last() == Some(&"fips-info") {
                super::fips_install::assert_fips_info_of_a_failed_module(&out.stdout);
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
        }
    }
}
