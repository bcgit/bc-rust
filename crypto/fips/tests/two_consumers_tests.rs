//! End to end, over two programs that link different subsets of the module (`tests/consumers`:
//! one makes an AES key and never powers on, the other powers on and uses every family crate).
//! Each is built in release with `--cfg bouncycastle_fips_integrity`, installed, and run. Both
//! must embed the same module table and module HMAC, equal to what the independent
//! `dev_scripts/fips_module_hmac.py` computes over this checkout and the consumers' own
//! `Cargo.lock`; both must pass the software integrity test once installed; and each must refuse
//! to run with its slot empty, one byte of its file changed (in a read-only segment, in the
//! segments the loader writes to, or in no segment at all), or the other program's value in its
//! slot. An installed program still runs once its file has been deleted or another renamed over
//! its path: it reads the file it is running from.
//!
//! The installer is the one this crate ships, `examples/install_integrity_hmac.rs`, included
//! here by path.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

use bouncycastle_digest::integrity::image_hmac;
use bouncycastle_fips::{external_crates, module_table};
use bouncycastle_fips_image::{
    ImageError, SLOT_LEN, SLOT_MAGIC_LEN, find_slot, find_test_marker, read_only_segments,
};

#[path = "common/nested_workspace.rs"]
mod nested_workspace;

// Its `main` is the example's, not this test's.
#[allow(dead_code)]
#[path = "../examples/install_integrity_hmac.rs"]
mod installer;

/// What the failure message of every consumer names (`integrity::FAILURE_HELP`).
const INTEGRITY_FAILED: &str = "--example install_integrity_hmac -- <program>";

/// One of the two programs.
struct Consumer {
    /// Its package in `tests/consumers`, and its binary's name.
    package: &'static str,
    /// The first line it prints, once the self-tests it needs have passed (its `PASSED`).
    passed: &'static str,
    /// The last line it prints.
    done: &'static str,
}

const AES_ONLY: Consumer = Consumer {
    package: "fips-consumer-aes-only",
    passed: "aes-only consumer: the AES key was made",
    done: "aes-only consumer done",
};

const EVERYTHING: Consumer = Consumer {
    package: "fips-consumer-everything",
    passed: "everything consumer: power-on passed",
    done: "every family crate used ok",
};

/// The `crypto` directory of this checkout.
fn crypto_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The copy of `tests/consumers` that the programs are built from, made once per test run; see
/// `common/nested_workspace.rs`.
fn consumers_workspace() -> &'static Path {
    static WORKSPACE: OnceLock<PathBuf> = OnceLock::new();
    WORKSPACE.get_or_init(|| {
        let dst = Path::new(env!("CARGO_TARGET_TMPDIR")).join("consumers-workspace");
        nested_workspace::copy_workspace("consumers", &dst)
    })
}

/// Builds `consumer` in release with the integrity test compiled in, once per test run, each on
/// its own (`-p`) so that neither's features reach the other, and returns the binary.
fn build(consumer: &Consumer) -> &'static Path {
    static AES_ONLY_BUILT: OnceLock<PathBuf> = OnceLock::new();
    static EVERYTHING_BUILT: OnceLock<PathBuf> = OnceLock::new();
    let cell =
        if consumer.package == AES_ONLY.package { &AES_ONLY_BUILT } else { &EVERYTHING_BUILT };
    cell.get_or_init(|| {
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("consumers-target");
        let manifest = consumers_workspace().join("Cargo.toml");
        let status = Command::new(env!("CARGO"))
            .args(["build", "--release", "--quiet", "--offline", "-p", consumer.package])
            .arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target)
            // The consumers' flags, not whatever this test run was built with.
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("RUSTFLAGS", "--cfg bouncycastle_fips_integrity")
            .status()
            .expect("cargo runs");
        assert!(status.success(), "building {} failed", consumer.package);
        target.join("release").join(consumer.package)
    })
}

/// A fresh copy of `consumer`, as built, private to the test `name`.
fn copy_of(consumer: &Consumer, name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("two-consumers-tests").join(name);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(consumer.package);
    fs::copy(build(consumer), &path).unwrap();
    path
}

/// The value `program` must carry in its slot.
fn value_of(program: &Path) -> [u8; 64] {
    image_hmac(&fs::read(program).unwrap()).unwrap()
}

/// Writes `value` into the slot of `program`.
fn write_slot(program: &Path, value: &[u8; 64]) {
    let mut image = fs::read(program).unwrap();
    let at = find_slot(&image).unwrap() as usize + SLOT_MAGIC_LEN;
    image[at..at + value.len()].copy_from_slice(value);
    fs::write(program, image).unwrap();
}

/// Installs `program` with the shipped installer.
fn install(program: &Path) {
    installer::install(program.to_str().unwrap()).unwrap();
}

fn run(program: &Path) -> Output {
    // The tests run on threads of one process, and each writes its own copy of a program. A
    // child forked by one thread while another has its copy open for writing inherits that
    // descriptor until it execs, and running the copy in that window fails with ETXTBSY.
    loop {
        match Command::new(program).output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            output => return output.unwrap(),
        }
    }
}

/// Runs the installed `consumer` at `program`, asserts that it passed and ran to the end, and
/// returns the module info it printed.
fn module_info_of(consumer: &Consumer, program: &Path) -> String {
    let output = run(program);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let info = stdout.strip_prefix(&format!("{}\n", consumer.passed)).expect("PASSED first");
    info.strip_suffix(&format!("{}\n", consumer.done)).expect("the done line last").to_string()
}

/// Asserts that `program` failed its integrity test, said what to do, and ran nothing after it.
fn assert_refuses_to_run(program: &Path) {
    let output = run(program);
    assert_eq!(output.status.code(), Some(1), "{}", program.display());
    assert!(output.stdout.is_empty(), "{}: no output after a failure", program.display());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(INTEGRITY_FAILED), "{stderr}");
}

fn flip_byte(path: &Path, at: usize) {
    let mut bytes = fs::read(path).unwrap();
    bytes[at] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The lines of the module info up to and including the external crates: the source pin,
/// without the toolchain record.
fn source_pin(info: &str) -> &str {
    let end = info.find("toolchain.").expect("the toolchain record follows the source pin");
    &info[..end]
}

#[test]
fn both_programs_embed_the_same_table_and_module_hmac_as_the_independent_script() {
    let aes_only = copy_of(&AES_ONLY, "same-table");
    let everything = copy_of(&EVERYTHING, "same-table");
    // Different subsets of the module, and so different programs, with different values.
    assert_ne!(fs::read(&aes_only).unwrap(), fs::read(&everything).unwrap());
    // Each holds exactly one test marker and one slot, whatever compiler and linker built it:
    // each search answers only for one. (No comparison with the constants here, which would
    // put a marker and a slot magic in this test binary.)
    for program in [&aes_only, &everything] {
        let image = fs::read(program).unwrap();
        assert!(find_test_marker(&image).is_ok(), "{}", program.display());
        assert!(find_slot(&image).is_ok(), "{}", program.display());
    }
    install(&aes_only);
    install(&everything);
    let aes_only_info = module_info_of(&AES_ONLY, &aes_only);
    let everything_info = module_info_of(&EVERYTHING, &everything);

    let pin = source_pin(&aes_only_info);
    assert_eq!(pin, source_pin(&everything_info));
    // Both records say the integrity test is compiled in, and show the flag that put it there.
    for info in [&aes_only_info, &everything_info] {
        assert!(info.contains("\ntoolchain.cfg.bouncycastle_fips_integrity on\n"), "{info}");
        assert!(info.contains("\ntoolchain.cfg.bouncycastle_fips_validated off\n"), "{info}");
        let rustflags = info.lines().find(|l| l.starts_with("toolchain.rustflags")).unwrap();
        assert!(rustflags.contains(" \"--cfg\" \"bouncycastle_fips_integrity\""), "{info}");
    }

    // The table is this crate's, entry by entry, then the module HMAC, then the external crates.
    let table = module_table();
    let external = external_crates();
    let lines: Vec<&str> = pin.lines().collect();
    assert_eq!(lines.len(), table.len() + 1 + external.len());
    for (line, entry) in lines.iter().zip(table) {
        assert_eq!(*line, format!("{} {}", entry.package, hex(&entry.hmac)));
    }
    assert!(lines[table.len()].starts_with("module-hmac "));
    for (line, e) in lines[table.len() + 1..].iter().zip(external) {
        assert_eq!(*line, format!("external {} {} {}", e.package, e.version, hex(&e.checksum)));
    }

    // And it is what the independent script computes over the boundary crates of this checkout
    // and the lock file the two programs were built with, which `build` has resolved.
    let lock = consumers_workspace().join("Cargo.lock");
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(crypto_dir().join("../dev_scripts/fips_module_hmac.py"));
    cmd.arg("--lock").arg(lock);
    for entry in table.iter().filter(|e| e.package.starts_with("bouncycastle-")) {
        cmd.arg(crypto_dir().join(entry.package.strip_prefix("bouncycastle-").unwrap()));
    }
    let script = cmd.output().unwrap_or_else(|e| {
        panic!(
            "python3 could not be run ({e}): this test needs python3 on the PATH to check the \
             module table against dev_scripts/fips_module_hmac.py; install it"
        )
    });
    assert!(script.status.success(), "{}", String::from_utf8_lossy(&script.stderr));
    assert_eq!(String::from_utf8(script.stdout).unwrap(), pin);
}

#[test]
fn each_program_refuses_to_run_with_an_empty_slot_or_a_changed_byte() {
    for consumer in [&AES_ONLY, &EVERYTHING] {
        let program = copy_of(consumer, "refuses");
        // As built, the slot is empty.
        assert_refuses_to_run(&program);
        install(&program);
        module_info_of(consumer, &program);

        // One byte of a read-only segment: of data the program reads only after the integrity
        // test, so that it runs into the test and reports it, rather than crashing on a changed
        // instruction. `bouncycastle-fips-image`'s and `integrity`'s own tests change bytes
        // across the image.
        let image = fs::read(&program).unwrap();
        let marker = image
            .windows(consumer.passed.len())
            .position(|w| w == consumer.passed.as_bytes())
            .expect("PASSED is in the file");
        let at = marker as u64 + 3;
        let segments = read_only_segments(&image).unwrap();
        assert!(segments.as_slice().iter().any(|s| s.offset <= at && at < s.offset + s.filesz));
        flip_byte(&program, at as usize);
        assert_refuses_to_run(&program);
        flip_byte(&program, at as usize);
        module_info_of(consumer, &program);

        // One byte of the slot's magic, which the value covers: the program finds its slot by
        // address and not by the magic, so it runs the test, and the test fails. An installer
        // finds no slot in such a file.
        let slot = find_slot(&image).unwrap() as usize;
        for at in [slot, slot + SLOT_MAGIC_LEN - 1] {
            flip_byte(&program, at);
            assert_eq!(find_slot(&fs::read(&program).unwrap()), Err(ImageError::NoSlot));
            assert_refuses_to_run(&program);
            flip_byte(&program, at);
        }
        module_info_of(consumer, &program);

        // The slot emptied again after installing.
        let mut emptied = image.clone();
        emptied[slot + SLOT_MAGIC_LEN..slot + SLOT_LEN].fill(0);
        fs::write(&program, emptied).unwrap();
        assert_refuses_to_run(&program);
    }
}

/// Where the 8 bytes of `mark`, little-endian, are in `image`: once, and in no read-only segment.
fn mark_offset(image: &[u8], mark: u64) -> usize {
    let found: Vec<usize> = image
        .windows(8)
        .enumerate()
        .filter(|(_, w)| *w == mark.to_le_bytes())
        .map(|(at, _)| at)
        .collect();
    assert_eq!(found.len(), 1, "{mark:#x} is in the file once");
    let at = found[0] as u64;
    let segments = read_only_segments(image).unwrap();
    assert!(
        !segments.as_slice().iter().any(|s| s.offset <= at && at < s.offset + s.filesz),
        "{mark:#x} is in a read-only segment"
    );
    found[0]
}

/// The file offsets of the segments of type `p_type` of the little-endian ELF64 `image` that
/// have every flag of `flags`, as `readelf -l` would show them: (`p_offset`, `p_filesz`).
fn segments_of(image: &[u8], p_type: usize, flags: usize) -> Vec<(usize, usize)> {
    let field = |at: usize, width: usize| {
        image[at..at + width].iter().rev().fold(0usize, |v, &b| (v << 8) | b as usize)
    };
    assert_eq!(image[..6], *b"\x7fELF\x02\x01", "a little-endian ELF64 file");
    let (phoff, phentsize, phnum) = (field(0x20, 8), field(0x36, 2), field(0x38, 2));
    (0..phnum)
        .map(|i| phoff + i * phentsize)
        .filter(|&ph| field(ph, 4) == p_type && field(ph + 4, 4) & flags == flags)
        .map(|ph| (field(ph + 8, 8), field(ph + 32, 8)))
        .collect()
}

// What the first format left out, dgh's review of PR #15, "to discuss" 2: the segments the
// loader writes to, RELRO among them, and what is in no segment. The loader does not read the
// changed bytes (the marks are plain numbers, and the end of the file is not loaded), so the
// program would run exactly as before: only the integrity test can refuse it.
#[cfg(all(target_pointer_width = "64", target_endian = "little"))]
#[test]
fn a_changed_byte_of_a_writable_segment_or_of_no_segment_is_refused() {
    let program = copy_of(&AES_ONLY, "writable");
    install(&program);
    module_info_of(&AES_ONLY, &program);
    let image = fs::read(&program).unwrap();

    // The marks of `tests/consumers/aes-only`, each in a writable `PT_LOAD` segment (type 1,
    // PF_W); the one with a pointer beside it under RELRO (`PT_GNU_RELRO`), the other not.
    // How many writable segments the two are in is the linker's: lld gives RELRO one of its
    // own, GNU ld the start of the one data segment.
    let writable = segments_of(&image, 1, 2);
    let relro = segments_of(&image, 0x6474_e552, 0);
    let within = |at: usize, segments: &[(usize, usize)]| {
        segments.iter().any(|&(offset, filesz)| (offset..offset + filesz).contains(&at))
    };
    let relocated = mark_offset(&image, 0x6b72_616d_2d6f_722d);
    let data = mark_offset(&image, 0x6b72_616d_2d77_722d);
    assert!(within(relocated, &writable), "{relocated:#x} in {writable:x?}");
    assert!(within(relocated, &relro), "{relocated:#x} in {relro:x?}");
    assert!(within(data, &writable), "{data:#x} in {writable:x?}");
    assert!(!within(data, &relro), "{data:#x} in {relro:x?}");

    // And the last byte of the file, which is in no segment (the section header table).
    let last = image.len() - 1;
    assert!(!within(last, &segments_of(&image, 1, 0)));
    assert!(
        read_only_segments(&image)
            .unwrap()
            .as_slice()
            .iter()
            .all(|s| s.offset + s.filesz <= last as u64)
    );

    for at in [relocated, data, last] {
        flip_byte(&program, at);
        assert_refuses_to_run(&program);
        flip_byte(&program, at);
        module_info_of(&AES_ONLY, &program);
    }

    // A byte added after the last is a change too.
    let mut longer = image.clone();
    longer.push(0);
    fs::write(&program, longer).unwrap();
    assert_refuses_to_run(&program);
}

/// Starts the installed aes-only consumer at `program` so that it waits, calls `meanwhile`, lets
/// the program go on, and returns what it printed.
fn run_waiting(program: &Path, meanwhile: impl FnOnce()) -> Output {
    let mut child = loop {
        let spawned = Command::new(program)
            .arg("wait")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        match spawned {
            // See `run`.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            child => break child.unwrap(),
        }
    };
    meanwhile();
    // The end of its input is what the program waits for.
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}

// The file the test reads is the one the kernel is running, whatever its path now names.
#[test]
fn the_installed_program_runs_from_a_deleted_file() {
    let program = copy_of(&AES_ONLY, "deleted");
    install(&program);

    let output = run_waiting(&program, || fs::remove_file(&program).unwrap());
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stdout).ends_with(&format!("{}\n", AES_ONLY.done)));
}

#[test]
fn the_installed_program_is_not_judged_by_a_file_renamed_over_it() {
    let program = copy_of(&AES_ONLY, "renamed-over");
    install(&program);
    // Another program with an integrity test, which as built fails it.
    let other = copy_of(&EVERYTHING, "renamed-over");

    let output = run_waiting(&program, || fs::rename(&other, &program).unwrap());
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // What the path names now is the other program, uninstalled.
    assert_refuses_to_run(&program);
}

#[test]
fn neither_program_runs_with_the_other_programs_value() {
    let aes_only = copy_of(&AES_ONLY, "swapped");
    let everything = copy_of(&EVERYTHING, "swapped");
    let aes_only_value = value_of(&aes_only);
    let everything_value = value_of(&everything);
    assert_ne!(aes_only_value, everything_value);

    write_slot(&aes_only, &everything_value);
    write_slot(&everything, &aes_only_value);
    assert_refuses_to_run(&aes_only);
    assert_refuses_to_run(&everything);

    // The value covers the program, not the slot: with its own, each runs.
    write_slot(&aes_only, &aes_only_value);
    write_slot(&everything, &everything_value);
    module_info_of(&AES_ONLY, &aes_only);
    module_info_of(&EVERYTHING, &everything);
}

/// Runs the installed everything consumer at `program` with `mode`, asserts that it ran to the
/// end, and returns the line it printed before the done line.
fn mode_line_of(program: &Path, mode: &str) -> String {
    let output = loop {
        match Command::new(program).arg(mode).output() {
            // See `run`.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            output => break output.unwrap(),
        }
    };
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let before_done = stdout.strip_suffix(&format!("{}\n", EVERYTHING.done)).expect("done last");
    before_done.lines().last().unwrap().to_string()
}

/// The numbers in `line`, in order.
fn numbers_of(line: &str) -> Vec<usize> {
    line.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).collect()
}

// AS03.07: output is inhibited while the pre-operational self-test is performed, a re-run
// included. The program re-runs the test until each of its threads has asked for every
// service; some call is begun during a re-run, or the check that none begun during one
// returned in it would be over nothing.
#[test]
fn a_re_run_of_the_integrity_test_holds_every_service_until_it_has_passed() {
    let program = copy_of(&EVERYTHING, "rerun");
    install(&program);

    let line = mode_line_of(&program, "rerun");
    println!("{line}");
    let [reruns, calls, not_held, refused] = numbers_of(&line)[..] else { panic!("{line}") };
    assert!(reruns >= 200, "{line}");
    assert!(calls > 0, "{line}");
    assert_eq!(not_held, 0, "{line}");
    assert_eq!(refused, 0, "{line}");
}

#[test]
fn a_re_run_that_fails_stops_every_service() {
    let program = copy_of(&EVERYTHING, "corrupt");
    install(&program);

    let line = mode_line_of(&program, "corrupt");
    println!("{line}");
    let [provided_after, refused_after] = numbers_of(&line)[..] else { panic!("{line}") };
    assert_eq!(provided_after, 0, "{line}");
    assert!(refused_after > 0, "{line}");
}

/// The shipped installer leaves alone what it cannot install: a missing file, a file that is not
/// a program built with the test, and one whose slot was taken out.
#[test]
fn the_installer_refuses_what_was_not_built_with_the_test() {
    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-such-program");
    let e = installer::install(missing.to_str().unwrap()).unwrap_err();
    assert!(e.starts_with("cannot be read"), "{e}");

    // This test binary is ELF, and built without the test.
    let own = copy_of(&EVERYTHING, "not-built-with-the-test");
    fs::copy(std::env::current_exe().unwrap(), &own).unwrap();
    let before = fs::read(&own).unwrap();
    let e = installer::install(own.to_str().unwrap()).unwrap_err();
    assert!(e.contains("not built with the software integrity test"), "{e}");
    assert_eq!(fs::read(&own).unwrap(), before);

    // A second slot magic: no one slot to write.
    let doubled = copy_of(&EVERYTHING, "two-slots");
    let mut image = fs::read(&doubled).unwrap();
    let at = find_slot(&image).unwrap() as usize;
    let magic = image[at..at + SLOT_MAGIC_LEN].to_vec();
    image.extend_from_slice(&magic);
    fs::write(&doubled, &image).unwrap();
    let e = installer::install(doubled.to_str().unwrap()).unwrap_err();
    assert!(e.contains("MultipleSlots"), "{e}");
    assert_eq!(fs::read(&doubled).unwrap(), image);
}
