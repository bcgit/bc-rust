//! The FIPS 140-3 software integrity test, and the binary HMAC it checks. Only compiled with the
//! `fips` cargo feature; the test itself only in a program built with
//! `--cfg bouncycastle_fips_integrity`.
//!
//! ISO/IEC 19790:2012 Section 7.10.2.2 [10.17] asks for an approved integrity technique over
//! every component within the boundary (the `bouncycastle-fips` crate docs quote it). The
//! technique here is HMAC-SHA-512 over the program's file, whole, in the format
//! `bouncycastle_fips_image` defines, against the value a post-link tool wrote into the
//! program's slot (`bouncycastle-fips`'s example `install_integrity_hmac`). So every component is covered,
//! whichever segment the linker put it in: code, constants, and the data the loader relocates
//! or the program writes (`.data.rel.ro`, `.got`, `.data`), as the file holds them. The running
//! program reads its file through `/proc/self/exe`, and in the same pass compares each
//! read-only segment it was loaded with to the file's bytes, so that the code that runs is the
//! code that was hashed. [`image_hmac`] computes the value over a file, as the tool does. A program built with the test also holds
//! `bouncycastle_fips_image::TEST_MARKER`, once, which the tool requires before it writes a
//! value: the slot is `bouncycastle-fips-image`'s and is there without this module.
//!
//! # When it runs
//!
//! It is a pre-operational self-test: it must pass before the module offers any service. Every
//! service of the module is gated on it, so it runs at the first use of any of them if
//! `self_test` has not run, whether or not the application calls
//! `bouncycastle_fips::power_on_self_tests()`:
//!
//! * the SHA-2 hashes and the HMAC keys are gated on it beside their own self-tests, since it
//!   is built on SHA-512 and HMAC, and so is SHA-1, whose self-test runs ahead of it;
//! * every other self-tested algorithm's self-test runs it first, and its gate admits only once
//!   its own self-test has passed, so no service of it exists before the integrity test has
//!   passed; from then on its gate passes [`module_gate`] too, which holds it while the
//!   integrity test runs again;
//! * a service with no self-test of its own passes [`module_gate`].
//!
//! HMAC-SHA-512 must pass its own self-test first (ISO/IEC 19790:2012 Section 7.10.1 [10.20],
//! quoted there too), so `self_test` runs the SHA-512 and HMAC
//! self-tests first if they have not passed. A failure, an unwritten slot included, enters the module error state like a failed CAST.
//!
//! # The module integrity check of a validated build
//!
//! A program built with `--cfg bouncycastle_fips_validated` has a second pre-operational
//! self-test, `module_integrity_self_test`: the module HMAC over the table of the module's
//! source HMACs, against the published value. The value is this crate's, read from
//! `expected_module_hmac.hex` beside its `Cargo.toml` when the crate is compiled; the table is
//! `bouncycastle-fips`'s, which depends on this crate, so no gate can run the check. Instead
//! every gate refuses, with [`SelfTestStatus::NotRun`], until the application has called
//! `bouncycastle_fips::power_on_self_tests()` or `pre_operational_self_tests()`, which run it:
//! in such a program first use alone does not start the module. The refusal is not a failure:
//! it leaves the module out of the error state, and the services are available once the call has
//! succeeded. It runs neither integrity test; a SHA-1, SHA-2, HMAC, Hash_DRBG or ECDSA gate may
//! run the hash and HMAC self-tests that come ahead of them. The check is made in
//! `require_passed`, which every gate already goes through for the software integrity test, so
//! the `cfg` needs `--cfg bouncycastle_fips_integrity` too, and the build fails without it.
//!
//! # The module-wide gate
//!
//! [`module_gate`] and [`require_module_gate`] are the gate of every service of the module that
//! has no self-test of its own (SM3, RIPEMD, BLAKE2, BLAKE3, Argon2id, HMAC or a KDF, PBKDF2 included,
//! over such a hash or over a hash from another crate; and, in the other crates of the module, the
//! ciphers and curves with no CAST). The requirement is AS03.07 (NIST SP 800-140, March 2020,
//! Section 6.3), quoted in the `bouncycastle-fips` crate docs: data output is inhibited during
//! the pre-operational self-tests and in the error state, with no exception for a service that
//! is not an approved one. So the gate admits
//!
//! * unless the module is in the error state (`bouncycastle_core::fips::error_state`), and,
//! * in a program built with `--cfg bouncycastle_fips_integrity`, only once the software
//!   integrity test has passed: the first call runs it, as the gate of a self-tested algorithm
//!   does, and a call made while another thread runs it, for the first time or again
//!   (`self_test`), waits for that run, and,
//! * with `--cfg bouncycastle_fips_validated` too, only once the module integrity check has
//!   passed, which the application's start-up call runs.
//!
//! The gate is passed where a service is made: a hash, a key, a worker, a derived output. A
//! function that returns a `Result` reports the refusal through it (`SelfTestNotPassed`, from
//! [`module_gate`]); a constructor that returns none panics ([`require_module_gate`]) and says
//! so under `# Panics`. What was made before the module failed stops at its next step, by the
//! error-state check alone (`bouncycastle_core::fips::assert_service_operational` before every
//! step that takes in or gives out data, or `check_operational` where the step returns a
//! `Result`): an object can only have been made once the integrity test had passed.
//!
//! Without the `cfg` the gate is one atomic load. It runs no self-test of its own, so a build
//! with `fips` on needs nothing to have run first. The self-tests' own hashes and HMAC keys
//! (`KatSHA256`, `KatSHA512`, SHA-1's and SHA-3's known-answer paths) do not pass through it:
//! the integrity test runs over them, and a gate in their way would wait on the test that
//! called it.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **The key is public and the value is not a secret.** The test detects corruption and casual
//!   tampering of the program file; anyone who can rewrite the file can rewrite the slot too.
//! * **Any code in a validated program can run the module integrity check**, since
//!   `module_integrity_self_test` is public: `bouncycastle-fips`, another crate, holds the
//!   table. The caller supplies the table and nothing else, so the check passes only for rows
//!   that give the published module HMAC; a call with any other table fails it and stops the
//!   module, as `bouncycastle_core::fips::enter_error_state` does. Rows that pass need not be
//!   the table embedded in the program, and they open the gates here until the start-up call,
//!   which runs the check over the embedded table whatever has passed.
//! * **A program built with the `cfg` refuses every service of the module until the post-link
//!   tool has written its slot**, and after any change to its file: `strip`, a re-link, a
//!   patch. That includes the services with no self-test of their own.
//! * **The test needs `/proc/self/exe`.** A program built with the `cfg` that cannot open it (no
//!   `/proc` in a `chroot` or sandbox), or for which it names another file (the program started
//!   as an argument of the dynamic loader), fails the test and offers no service.
//! * **An execute-only file, or a debugger's breakpoint, fails the test.** A program whose file
//!   it may not read (mode `0111`) offers no service, nor does one run with a software
//!   breakpoint in its code when the test runs: the mapped code then differs from the file.
//! * **The writable segments are verified as the file holds them, not as they are in memory**
//!   when the test runs, where the loader has relocated them and the program written them. The
//!   shared libraries a program loads, and the loader, are not part of its file and are not
//!   covered. See `bouncycastle_fips_image`'s Security Considerations.
//!
//! # Memory Usage
//!
//! The test reads the file 4096 bytes at a time into a buffer on the stack, beside the 4096-byte
//! copy of the program's headers `bouncycastle_fips_image` makes; the file is never held whole.
//! Its time is that of HMAC-SHA-512 over the length of the file, debug information included, at
//! the first use of the module.

use bouncycastle_core::fips::{
    SelfTestStatus, SelfTestedAlgorithm, check_operational, error_state,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::MACGenerator;
use bouncycastle_fips_image::{ImageError, KEY, VALUE_LEN, find_slot, for_each_hashed_range};
#[cfg(any(test, bouncycastle_fips_integrity))]
use {
    bouncycastle_core::symmetric_key::MACVerificationKey,
    bouncycastle_core::traits::MACVerifier,
    bouncycastle_fips_image::{FileWalk, Segment, Segments},
    bouncycastle_utils::secret::Secret,
};

use crate::hmac::{HMACKey, HMACParams};
use crate::sha2::SHA512;

#[cfg(bouncycastle_fips_integrity)]
pub use self::test::{require_passed, self_test, self_test_status};

#[cfg(all(bouncycastle_fips_integrity, bouncycastle_fips_validated))]
pub use self::module_check::{module_integrity_self_test, module_integrity_status};

// A validated module verifies its software before it offers a service (ISO/IEC 19790:2012
// Section 7.10.2.2 [10.17]), which is the software integrity test's to do: the module integrity
// check covers the table of source HMACs, not the code.
#[cfg(all(bouncycastle_fips_validated, not(bouncycastle_fips_integrity)))]
compile_error!(
    "`--cfg bouncycastle_fips_validated` needs `--cfg bouncycastle_fips_integrity` as well: a \
     validated module must run the software integrity test before it offers a service. Give both \
     in RUSTFLAGS or in `build.rustflags`"
);

/// What a service refused in a program built with `--cfg bouncycastle_fips_validated` needs, if
/// the application has not made its start-up call.
#[cfg(all(bouncycastle_fips_integrity, bouncycastle_fips_validated))]
const START_UP_HELP: &str = "the FIPS 140-3 pre-operational self-tests have not passed yet; a \
    validated build needs a start-up call before the first use of the module: \
    `bouncycastle_fips::power_on_self_tests()` or `pre_operational_self_tests()`";

/// Why a gate refused, for the panic of a constructor that returns no `Result`: the start-up
/// call that is missing, if this is a program built with `--cfg bouncycastle_fips_validated` whose
/// module integrity check has not passed and nothing has failed. `None` in any other case, and in
/// any other program.
pub fn start_up_help() -> Option<&'static str> {
    #[cfg(all(bouncycastle_fips_integrity, bouncycastle_fips_validated))]
    if matches!(module_integrity_status(), SelfTestStatus::NotRun | SelfTestStatus::Running) {
        return Some(START_UP_HELP);
    }
    None
}

/// What to do when the software integrity test fails, for a program to print with the error: the
/// value in its slot is not the binary HMAC of its file, or none was written.
pub const FAILURE_HELP: &str = "the FIPS 140-3 software integrity test failed: the program's \
    file does not match the value written into it, or none was written. If it has \
    just been built or stripped, write the value with `cargo bc-fips install <program>` \
    (bc-fips-tools-rust), or with `cargo run -p bouncycastle-fips --example \
    install_integrity_hmac -- <program>` in a bc-rust checkout; otherwise the file has changed \
    since the value was written, and \
    should be replaced, not installed again. The test passes only in an executable: a shared \
    object that holds the module cannot pass it";

/// The module-wide gate of a service with no self-test of its own, for a call that can return
/// the refusal: `Ok` unless the module is in the error state, and, in a program built with
/// `--cfg bouncycastle_fips_integrity`, only once the software integrity test has passed. The
/// first call in such a program runs the test (and the SHA-512 and HMAC self-tests it is built
/// on); a call made while another thread runs it waits for that run. With
/// `--cfg bouncycastle_fips_validated` too, it refuses until the application's start-up call has
/// run the module integrity check. See
/// [the module docs](self#the-module-wide-gate) for where it is called.
///
/// # Errors
/// [`SelfTestStatus::Failed`] if the module is in the error state or the software integrity test
/// has failed, or [`SelfTestStatus::NotRun`] in a validated build with no start-up call yet, for
/// the caller to wrap in its own error's `SelfTestNotPassed`.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::errors::KDFError;
/// use bouncycastle_digest::integrity::module_gate;
///
/// fn derive(out: &mut [u8]) -> Result<usize, KDFError> {
///     module_gate().map_err(KDFError::SelfTestNotPassed)?;
///     // ... a derivation that has no self-test of its own ...
///     Ok(out.len())
/// }
/// # derive(&mut [0u8; 4]).unwrap();
/// ```
pub fn module_gate() -> Result<(), SelfTestStatus> {
    check_operational()?;
    // After the error-state check, so that a module that has failed runs nothing more. The
    // test's own hashes and HMAC key do not come through here.
    #[cfg(bouncycastle_fips_integrity)]
    test::require_passed().map_err(|e| e.status())?;
    Ok(())
}

/// [`module_gate`] for a constructor that returns no `Result`, of the service named `service`.
///
/// # Panics
/// If the gate refuses, naming `service` and the cause: the algorithm whose failure put the
/// module in the error state, for a failed software integrity test, [`FAILURE_HELP`], or, in a
/// validated build, the start-up call that has not been made.
/// `bouncycastle_fips::power_on_self_tests()` at startup reports either as an `Err` instead.
pub fn require_module_gate(service: &str) {
    if module_gate().is_err() {
        refuse_service(service);
    }
}

/// The panic of [`require_module_gate`] and of [`image_hmac`]. A refusal means the module is in
/// the error state, which a failed integrity test enters, or, in a validated build, that no
/// start-up call has been made.
#[cold]
#[inline(never)]
fn refuse_service(service: &str) -> ! {
    match error_state() {
        Some(SelfTestedAlgorithm::SoftwareIntegrity) => {
            panic!("{service} cannot be used: {FAILURE_HELP}")
        }
        Some(cause) => panic!(
            "{service} cannot be used: the module is in the FIPS 140-3 error state since the {} \
             self-test failed",
            cause.name()
        ),
        None => panic!(
            "{service} cannot be used: {}",
            start_up_help().unwrap_or("the FIPS 140-3 module gate refused it")
        ),
    }
}

/// The binary HMAC of the ELF file `image`: the value the post-link tool writes into its slot,
/// which this finds by its magic. It covers every byte of `image` but that value. The HMAC is the
/// public, gated HMAC-SHA-512, so in a program built with `--cfg bouncycastle_fips_integrity`
/// this is available only once that program's own integrity test has passed.
///
/// # Errors
/// [`ImageError::NoSlot`] or [`ImageError::MultipleSlots`] from the slot search; those of
/// `bouncycastle_fips_image::read_only_segments`; [`ImageError::Truncated`] if a read-only
/// segment's bytes reach past the end of `image`; [`ImageError::SlotOutsideSegments`] if the
/// slot is not in a read-only segment.
///
/// # Panics
/// If HMAC-SHA-512 cannot be used: its self-test or the SHA-512 one has failed, or, in a program
/// built with the `cfg`, that program's own integrity test has not passed; or, in one built
/// with `--cfg bouncycastle_fips_validated` too, there has been no start-up call.
///
/// # Usage Examples
///
/// ```no_run
/// use bouncycastle_digest::integrity::image_hmac;
///
/// let program = std::fs::read("target/release/my-program").unwrap();
/// let value = image_hmac(&program).expect("an ELF file with one integrity slot");
/// ```
pub fn image_hmac(image: &[u8]) -> Result<[u8; VALUE_LEN], ImageError> {
    let slot_offset = find_slot(image)?;
    let Some(key) = key::<SHA512>() else { refuse_service("The binary HMAC") };
    let mut generator = key.create_generator();
    for_each_hashed_range(image, slot_offset, |b| generator.do_update(b))?;
    Ok(generator.do_final())
}

/// [`KEY`] as an HMAC key over `H`. `None` if `H`'s HMAC gate refuses it.
fn key<H>() -> Option<HMACKey<H>>
where
    H: HMACParams<MACKey = KeyMaterial<VALUE_LEN>>,
{
    // A public, fixed key: the strength check a key normally gets does not apply. 41 bytes fit
    // 64, and it is tagged a MAC key, so only the HMAC gate can refuse it.
    let material = KeyMaterial::<VALUE_LEN>::from_bytes_as_type(KEY, KeyType::MACKey).ok()?;
    HMACKey::<H>::from_key_material_allow_weak(&material).ok()
}

/// How many bytes of the file [`verify`] reads at a time.
#[cfg(any(test, bouncycastle_fips_integrity))]
const PIECE_LEN: usize = 4096;

/// Whether `expected` is the binary HMAC, under an HMAC over `H`, of the file that `read` gives
/// piece by piece (the count of bytes it put at the start of the buffer, 0 at the end of the
/// file, `None` if it could not read), with the slot at file offset `slot_offset`; and each of
/// `segments`, the file's read-only segments, has the same bytes in the file as `mapped` gives
/// for it. The value is compared in constant time. `false` for an all-zero `expected`, the slot
/// as compiled, and wherever the file cannot be read or walked. Whatever it returns, the buffer
/// it read the file into, the HMAC key and states and the value it computed are zeroized first.
#[cfg(any(test, bouncycastle_fips_integrity))]
fn verify<'m, H>(
    segments: &Segments,
    slot_offset: u64,
    mut mapped: impl FnMut(&Segment) -> Option<&'m [u8]>,
    mut read: impl FnMut(&mut [u8]) -> Option<usize>,
    expected: &[u8; VALUE_LEN],
) -> bool
where
    H: HMACParams<MACKey = KeyMaterial<VALUE_LEN>>,
{
    // Fail closed on the slot as compiled, before the post-link tool has written it. The HMAC
    // cannot come out all-zero in practice; this makes the rule explicit.
    if expected.iter().all(|&b| b == 0) {
        return false;
    }
    let Some(key) = key::<H>() else { return false };
    let mut verifier = key.create_verifier();
    let Ok(mut walk) = FileWalk::new(segments, slot_offset) else { return false };
    // Zeroized when this returns, on every path, as the key, the HMAC's hash states and the
    // value it computes are by their own types.
    let mut buf: Secret<[u8; PIECE_LEN]> = Secret::new();
    loop {
        // A count the buffer does not hold is a reader that cannot be believed.
        let Some(piece) = read(&mut *buf).and_then(|n| buf.get(..n)) else { return false };
        if piece.is_empty() {
            break;
        }
        if walk.feed(piece, &mut mapped, |b| verifier.do_update(b)).is_err() {
            return false;
        }
    }
    walk.finish().is_ok() && verifier.do_verify_final(expected).is_ok()
}

/// The text of `expected_module_hmac.hex`, beside this crate's `Cargo.toml`: the published
/// module HMAC of the validated version of the module, which `--cfg bouncycastle_fips_validated`
/// holds the build (`bouncycastle-fips`'s build script reads the same file) and the module
/// integrity check to.
///
/// No version of the module is validated yet. Until one is frozen, the file holds 128 zeros,
/// which is no module's HMAC, so a validated build of a checkout fails until the value of its
/// sources is written there (`dev_scripts/fips_module_hmac.py --write-expected`). The failing
/// build prints that value.
///
/// The file is outside `src/` and in no row of the module table, since the value depends on
/// every row. The source pin lets this one line read it in (`UNHASHED_MODULE_INCLUDE` in
/// crypto/fips-build).
#[cfg(any(test, all(bouncycastle_fips_integrity, bouncycastle_fips_validated)))]
const EXPECTED_MODULE_HMAC_HEX: &str = include_str!("../expected_module_hmac.hex");

/// The module HMAC that `text` holds: 128 lowercase hex digits, followed by nothing, a line
/// feed, or a carriage return and a line feed (a Windows checkout's line end). `None` for
/// anything else. `parse_expected` in crypto/fips-build reads the same form for
/// `bouncycastle-fips`'s build script.
#[cfg(any(test, all(bouncycastle_fips_integrity, bouncycastle_fips_validated)))]
const fn decode_module_hmac(text: &str) -> Option<[u8; VALUE_LEN]> {
    let digits = match text.as_bytes() {
        [digits @ .., b'\r', b'\n'] | [digits @ .., b'\n'] => digits,
        digits => digits,
    };
    if digits.len() != 2 * VALUE_LEN {
        return None;
    }
    let mut hmac = [0u8; VALUE_LEN];
    let mut i = 0;
    while i < VALUE_LEN {
        let (Some(high), Some(low)) = (hex_digit(digits[2 * i]), hex_digit(digits[2 * i + 1]))
        else {
            return None;
        };
        hmac[i] = (high << 4) | low;
        i += 1;
    }
    Some(hmac)
}

/// The value of the lowercase hex digit `c`.
#[cfg(any(test, all(bouncycastle_fips_integrity, bouncycastle_fips_validated)))]
const fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Whether `expected` is the module HMAC of `table`: HMAC-SHA-512 under [`KEY`] over each entry's
/// package name, a zero byte and its 64 bytes, in the order given. The HMAC is over the ungated
/// SHA-512, as the software integrity test's is, since every gate waits on this check.
#[cfg(any(test, all(bouncycastle_fips_integrity, bouncycastle_fips_validated)))]
fn module_hmac_matches<'a>(
    table: impl IntoIterator<Item = (&'a str, &'a [u8; VALUE_LEN])>,
    expected: &[u8; VALUE_LEN],
) -> bool {
    let Some(key) = key::<crate::sha2::KatSHA512>() else { return false };
    let mut verifier = key.create_verifier();
    for (package, hmac) in table {
        verifier.do_update(package.as_bytes());
        verifier.do_update(&[0]);
        verifier.do_update(hmac);
    }
    verifier.do_verify_final(expected).is_ok()
}

/// The module integrity check, its status and its gate: only in a program built with
/// `--cfg bouncycastle_fips_validated`, which needs `--cfg bouncycastle_fips_integrity` too.
#[cfg(all(bouncycastle_fips_integrity, bouncycastle_fips_validated))]
mod module_check {
    use bouncycastle_core::fips::{
        SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state, opaque,
    };
    use bouncycastle_fips_image::VALUE_LEN;

    /// The module integrity check's status. Only [`module_integrity_self_test`] runs it.
    static STATUS: SelfTestStatusCell =
        SelfTestStatusCell::new_pre_operational(SelfTestedAlgorithm::ModuleIntegrity);

    /// The published module HMAC, decoded when this crate is compiled: a file that is not 128
    /// lowercase hex digits and a line end does not build.
    const EXPECTED_MODULE_HMAC: [u8; VALUE_LEN] =
        match super::decode_module_hmac(super::EXPECTED_MODULE_HMAC_HEX) {
            Some(hmac) => hmac,
            None => {
                panic!("expected_module_hmac.hex is not 128 lowercase hex digits and a line end")
            }
        };

    /// Runs the module integrity check of a validated build: the module HMAC of `table`, the
    /// package names and source HMACs of the crates in the module, against the published value
    /// compiled into this crate. Runs the software integrity test first if it has not passed
    /// (and the SHA-512 and HMAC self-tests ahead of it), so that `table` and the value are read
    /// from a verified program.
    ///
    /// **An application calls `bouncycastle_fips::power_on_self_tests()` or
    /// `pre_operational_self_tests()` instead**, which pass the module's own table. This is
    /// public because `bouncycastle-fips` holds the table and depends on this crate, whose gates
    /// wait for the result; Rust has no visibility between one other crate and every crate. The
    /// caller chooses the table and not the value, so only rows that give the published module
    /// HMAC pass.
    ///
    /// # Errors
    /// * [`SelfTestError::KnownAnswerMismatch`] for [`SelfTestedAlgorithm::ModuleIntegrity`] if
    ///   the value differs, or the error of a self-test ahead of it that failed. The module is
    ///   then in the error state until the program restarts.
    /// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything,
    ///   if the module is already in the error state.
    pub fn module_integrity_self_test<'a>(
        table: impl IntoIterator<Item = (&'a str, &'a [u8; VALUE_LEN])>,
    ) -> Result<(), SelfTestError> {
        // In the error state the cell refuses by itself, naming this check.
        if error_state().is_none() && super::self_test_status() != SelfTestStatus::Passed {
            super::self_test()?;
        }
        STATUS.run(|| {
            let matches = super::module_hmac_matches(table, opaque(&EXPECTED_MODULE_HMAC));
            // Ahead of the status, so that once it reads `Passed` this has been recorded.
            if matches {
                bouncycastle_core::fips::note_started();
            }
            matches
        })
    }

    /// Where the module integrity check stands. No service of the module is offered until it
    /// reads [`SelfTestStatus::Passed`].
    pub fn module_integrity_status() -> SelfTestStatus {
        STATUS.get()
    }

    /// The gate on the check: `Ok` once it has passed. It waits for a run in progress on another
    /// thread, and runs nothing itself.
    ///
    /// # Errors
    /// [`SelfTestError::NotPassed`] with [`SelfTestStatus::NotRun`] or
    /// [`SelfTestStatus::Failed`].
    pub(super) fn require_passed() -> Result<(), SelfTestError> {
        STATUS.wait()
    }
}

/// The test itself, its status and its gate: only in a program built with the `cfg`.
#[cfg(bouncycastle_fips_integrity)]
mod test {
    use bouncycastle_core::fips::{
        SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, error_state,
    };
    use bouncycastle_fips_image::{ProgramFile, ProgramImage, slot_value, test_marker_is_at};

    use crate::sha2::KatSHA512;

    // What shows a post-link tool that this module, the test itself, is in the program, and not
    // only the slot, which `bouncycastle-fips-image` compiles in on its own
    // (`bouncycastle_fips_image::find_test_marker`). `check` reads it, which is what puts it
    // in every program that can run the test: `#[used]` alone does not keep a static nothing
    // reads through a linker's section collection under every compiler (rustc 1.88 with GNU
    // ld drops it). It must stay in this module, whose `cfg` is the test's.
    #[used]
    static TEST_MARKER: [u8; 16] = bouncycastle_fips_image::TEST_MARKER;

    /// The software integrity test's status. Only [`self_test`] runs it.
    static STATUS: SelfTestStatusCell =
        SelfTestStatusCell::new_pre_operational(SelfTestedAlgorithm::SoftwareIntegrity);

    /// Runs the software integrity test: HMAC-SHA-512 of this program's file, read through
    /// `/proc/self/exe`, against the value in its slot, and the program's read-only segments as
    /// mapped against the same bytes of the file. Runs the SHA-512 and HMAC self-tests first if they
    /// have not passed. If it has not run when the first service of any self-tested algorithm is
    /// asked for, that service's gate runs it.
    ///
    /// It may be run again at any time, and is then performed as the first time: the status
    /// reads [`SelfTestStatus::Running`] and every gate waits for the result (AS03.07, quoted in
    /// the `bouncycastle-fips` crate docs), so no hash, key, worker or derived output is made
    /// until it has passed. A call already past its gate when the run begins finishes, and an
    /// object made before it carries on.
    ///
    /// # Errors
    /// * [`SelfTestError::KnownAnswerMismatch`] for [`SelfTestedAlgorithm::SoftwareIntegrity`] if
    ///   the value differs, the slot was never written, a read-only segment in memory differs
    ///   from the file, or the program's file or headers cannot be read;
    ///   or the SHA-512 or HMAC self-test's error if that fails. The module is then in the error
    ///   state until the program restarts.
    /// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything,
    ///   if the module is already in the error state.
    pub fn self_test() -> Result<(), SelfTestError> {
        // ISO/IEC 19790:2012 Section 7.10.1 [10.20]: the integrity technique's algorithm first
        // passes its self-test. In the error state the cell refuses by itself, naming this test.
        if error_state().is_none() {
            if crate::sha2::sha512_self_test_status() != SelfTestStatus::Passed {
                crate::sha2::sha512_self_test()?;
            }
            if crate::hmac::self_test_status() != SelfTestStatus::Passed {
                crate::hmac::self_test()?;
            }
        }
        STATUS.run(check)
    }

    /// Where the software integrity test stands. No service of a self-tested algorithm is
    /// offered until it reads [`SelfTestStatus::Passed`].
    pub fn self_test_status() -> SelfTestStatus {
        STATUS.get()
    }

    /// The gate every self-tested algorithm passes before it offers a service: `Ok` once the
    /// software integrity test has passed. In a program built with
    /// `--cfg bouncycastle_fips_validated` the module integrity check must have passed first: if
    /// it has not run, this refuses and runs nothing. On first use (`NotRun`) it runs the test,
    /// and while another thread's run is in progress (`Running`), the first or a later one, it
    /// waits for that run.
    ///
    /// # Errors
    /// [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`] if the test has failed or
    /// the module is in the error state, or the error of the run this started. In a validated
    /// build, [`SelfTestError::NotPassed`] for [`SelfTestedAlgorithm::ModuleIntegrity`] with
    /// [`SelfTestStatus::NotRun`] if there has been no start-up call.
    pub fn require_passed() -> Result<(), SelfTestError> {
        // Not in the error state, which is reported below as in any other build.
        #[cfg(bouncycastle_fips_validated)]
        if error_state().is_none() {
            super::module_check::require_passed()?;
        }
        match STATUS.get() {
            SelfTestStatus::Passed => Ok(()),
            SelfTestStatus::NotRun => self_test(),
            // Not `self_test`, which would run the test once more after a run that passed.
            SelfTestStatus::Running => STATUS.wait(),
            SelfTestStatus::Failed => Err(SelfTestError::NotPassed(
                SelfTestedAlgorithm::SoftwareIntegrity,
                SelfTestStatus::Failed,
            )),
        }
    }

    /// Whether the binary HMAC of the program's file matches the slot, and the mapped read-only
    /// segments the file. Fails closed: an empty slot, headers or a file it cannot read, a slot
    /// outside the read-only segments, all fail. Over the ungated SHA-512, so that it passes
    /// through no gate that waits on this test.
    fn check() -> bool {
        // The slot as mapped. It lies in a read-only segment, so the walk also holds it to the
        // slot in the file.
        let expected = slot_value();
        if !test_marker_is_at(&TEST_MARKER) {
            return false;
        }
        let Some(image) = ProgramImage::of_this_program() else { return false };
        let Some(slot_offset) = image.slot_offset() else { return false };
        let Some(mut file) = ProgramFile::open() else { return false };
        super::verify::<KatSHA512>(
            image.segments(),
            slot_offset,
            |s| image.bytes(s),
            |buf| file.read(buf),
            &expected,
        )
    }
}

// The startup check cannot pass in a test binary, whose slot the post-link tool never writes,
// and the status is process-global; so these check the value computed over a file against the
// same file, read in pieces, and its segments. The test of the running program is
// `tests/integrity_fips_*`, and the installed programs of `cli`, `cli-fips` and
// `bouncycastle-fips`.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    extern crate std;
    use super::*;
    use crate::sha2::KatSHA512;
    use bouncycastle_fips_image::{SLOT_LEN, SLOT_MAGIC_LEN, file_bytes, read_only_segments};
    use std::vec::Vec;

    // The module integrity check of a validated build, over tables of this test's: its own table
    // always matches, which the build sees to.
    #[test]
    fn the_module_hmac_matches_its_own_table_alone() {
        let table = [("a", [0x11; VALUE_LEN]), ("bc", [0x22; VALUE_LEN])];
        let mut encoded = Vec::new();
        for (package, hmac) in &table {
            encoded.extend_from_slice(package.as_bytes());
            encoded.push(0);
            encoded.extend_from_slice(hmac);
        }
        let key = key::<KatSHA512>().unwrap();
        let mut generator = key.create_generator();
        generator.do_update(&encoded);
        let expected: [u8; VALUE_LEN] = generator.do_final();
        let matches = |table: &[(&str, [u8; VALUE_LEN])], expected: &[u8; VALUE_LEN]| {
            module_hmac_matches(table.iter().map(|(package, hmac)| (*package, hmac)), expected)
        };
        assert!(matches(&table, &expected));

        for i in 0..VALUE_LEN {
            let mut bad = expected;
            bad[i] ^= 1;
            assert!(!matches(&table, &bad), "expected value, byte {i}");
            for entry in 0..table.len() {
                let mut bad = table;
                bad[entry].1[i] ^= 1;
                assert!(!matches(&bad, &expected), "entry {entry}, byte {i}");
            }
        }
        let [first, second] = table;
        assert!(!matches(&[second, first], &expected), "the order counts");
        assert!(!matches(&[first], &expected), "a missing entry");
        assert!(!matches(&[("b", first.1), second], &expected), "another name");
        assert!(!matches(&[], &expected));
    }

    /// 64 bytes whose 128 hex digits have every digit in both places of a byte: byte `i` is
    /// `37 * i + 0xa5`.
    const HEX: &str = "a5caef14395e83a8cdf2173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20\
                       456a8fb4d9fe23486d92b7dc01264b7095badf04294e7398bde2072c51769bc0";

    fn hex_bytes() -> [u8; VALUE_LEN] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(0xa5))
    }

    /// `HEX` with `tail` after it, decoded.
    fn decoded_with(tail: &[u8]) -> Option<[u8; VALUE_LEN]> {
        let text = [HEX.as_bytes(), tail].concat();
        decode_module_hmac(core::str::from_utf8(&text).unwrap())
    }

    // The decoder of `expected_module_hmac.hex` runs when the crate is compiled, and only in a
    // validated build, so no public call reaches it; these run it on known values.
    #[test]
    fn the_module_hmac_decodes_from_128_hex_digits_and_one_line_end() {
        assert_eq!(HEX.len(), 2 * VALUE_LEN);
        for tail in [&b""[..], b"\n", b"\r\n"] {
            assert_eq!(decoded_with(tail), Some(hex_bytes()), "{tail:?}");
        }
        for tail in [&b"\r"[..], b"\n\n", b"\r\n\n", b"\n\r", b" ", b" \n", b"0", b"00", b"00\n"] {
            assert_eq!(decoded_with(tail), None, "{tail:?}");
        }
        assert_eq!(decode_module_hmac(""), None);
        assert_eq!(decode_module_hmac("\n"), None);
        assert_eq!(decode_module_hmac(&HEX[1..]), None);
        assert_eq!(decode_module_hmac(&HEX[2..]), None);
    }

    // A byte that is not a lowercase hex digit, in either place of any byte, is refused.
    #[test]
    fn a_text_with_anything_but_a_lowercase_hex_digit_is_refused() {
        for at in 0..HEX.len() {
            for bad in *b"AFg`/:G@ \nx" {
                let mut text = [0u8; 2 * VALUE_LEN];
                text.copy_from_slice(HEX.as_bytes());
                text[at] = bad;
                let text = core::str::from_utf8(&text).unwrap();
                assert_eq!(decode_module_hmac(text), None, "{bad} at {at}");
            }
        }
    }

    #[test]
    fn the_hex_digits_are_0_to_9_and_a_to_f() {
        for c in 0..=u8::MAX {
            let value = match c {
                b'0'..=b'9' => Some(c - 0x30),
                b'a'..=b'f' => Some(c - 0x61 + 10),
                _ => None,
            };
            assert_eq!(hex_digit(c), value, "{c}");
        }
        assert_eq!(hex_digit(b'0'), Some(0));
        assert_eq!(hex_digit(b'9'), Some(9));
        assert_eq!(hex_digit(b'a'), Some(10));
        assert_eq!(hex_digit(b'f'), Some(15));
    }

    // The compile-time check of a validated build, which other builds do not make: the file in
    // this checkout decodes.
    #[test]
    fn the_checked_in_file_decodes() {
        assert!(decode_module_hmac(EXPECTED_MODULE_HMAC_HEX).is_some());
    }

    /// This test binary's file and its read-only segments, and a stand-in slot offset at the end
    /// of the first segment: the binary has no slot, and only the offset matters to the HMAC.
    fn this_file() -> (Vec<u8>, Segments, u64) {
        let file = std::fs::read("/proc/self/exe").unwrap();
        let segments = read_only_segments(&file).unwrap();
        let first = segments.as_slice()[0];
        assert!(first.filesz >= 2 * SLOT_LEN as u64);
        (file, segments, first.offset + first.filesz - SLOT_LEN as u64)
    }

    /// HMAC-SHA-512 under [`KEY`] of `file` without the value of the slot at `slot`, computed
    /// without the walk.
    fn value_over_file(file: &[u8], slot: u64) -> [u8; VALUE_LEN] {
        let slot = usize::try_from(slot).unwrap();
        let key = key::<KatSHA512>().unwrap();
        let mut generator = key.create_generator();
        generator.do_update(&file[..slot + SLOT_MAGIC_LEN]);
        generator.do_update(&file[slot + SLOT_LEN..]);
        generator.do_final()
    }

    /// A reader of `file`, at most `at_most` bytes a call.
    fn reader(file: &[u8], at_most: usize) -> impl FnMut(&mut [u8]) -> Option<usize> + '_ {
        let mut rest = file;
        move |buf| {
            let n = rest.len().min(buf.len()).min(at_most);
            buf[..n].copy_from_slice(&rest[..n]);
            rest = &rest[n..];
            Some(n)
        }
    }

    /// [`verify`] of `file` as read, against `mapped` as the segments in memory.
    fn verifies(
        file: &[u8],
        mapped: &[u8],
        segments: &Segments,
        slot: u64,
        value: &[u8; VALUE_LEN],
    ) -> bool {
        let bytes = |s: &Segment| file_bytes(mapped, s);
        verify::<KatSHA512>(segments, slot, bytes, reader(file, PIECE_LEN), value)
    }

    #[test]
    fn the_value_verifies_and_one_wrong_bit_does_not() {
        let (file, segments, slot) = this_file();
        let value = value_over_file(&file, slot);
        assert!(verifies(&file, &file, &segments, slot, &value));
        // However short the reads are.
        let bytes = |s: &Segment| file_bytes(&file, s);
        assert!(verify::<KatSHA512>(&segments, slot, bytes, reader(&file, 1000), &value));
        for i in [0, VALUE_LEN - 1] {
            let mut wrong = value;
            wrong[i] ^= 1;
            assert!(!verifies(&file, &file, &segments, slot, &wrong));
        }
        // The slot as compiled never verifies.
        assert!(!verifies(&file, &file, &segments, slot, &[0; VALUE_LEN]));
        // A slot outside every read-only segment never verifies.
        assert!(!verifies(&file, &file, &segments, u64::MAX - 8, &value));
    }

    #[test]
    fn a_file_that_cannot_be_read_to_its_end_does_not_verify() {
        let (file, segments, slot) = this_file();
        let value = value_over_file(&file, slot);
        let bytes = |s: &Segment| file_bytes(&file, s);

        // A read that fails, at once or half way.
        assert!(!verify::<KatSHA512>(&segments, slot, bytes, |_| None, &value));
        let mut inner = reader(&file[..file.len() / 2], PIECE_LEN);
        let failing = |buf: &mut [u8]| inner(buf).filter(|&n| n != 0);
        assert!(!verify::<KatSHA512>(&segments, slot, bytes, failing, &value));
        // A reader that claims more than the buffer holds.
        assert!(!verify::<KatSHA512>(&segments, slot, bytes, |b| Some(b.len() + 1), &value));

        // A file that ends inside a read-only segment, even with the value of what was read:
        // a byte short of the last one's end. The stand-in slot here is at the start of the
        // first segment, since in a program with one read-only segment the last is the first,
        // and the shortened file must hold the slot whole to have a value.
        let slot = segments.as_slice()[0].offset;
        let value = value_over_file(&file, slot);
        assert!(verify::<KatSHA512>(&segments, slot, bytes, reader(&file, PIECE_LEN), &value));
        let last = segments.as_slice().last().unwrap();
        let short = &file[..usize::try_from(last.offset + last.filesz).unwrap() - 1];
        let short_value = value_over_file(short, slot);
        assert!(!verify::<KatSHA512>(
            &segments,
            slot,
            bytes,
            reader(short, PIECE_LEN),
            &short_value
        ));
    }

    #[test]
    fn every_part_of_the_file_is_covered_but_the_slots_value() {
        let (file, segments, slot) = this_file();
        let value = value_over_file(&file, slot);
        let at = usize::try_from(slot).unwrap();

        // A byte of the slot's value is not hashed, but it is in a read-only segment, so the
        // file and memory must still agree on it.
        for in_value in [at + SLOT_MAGIC_LEN, at + SLOT_LEN - 1] {
            let mut changed = file.clone();
            changed[in_value] ^= 1;
            assert_eq!(value_over_file(&changed, slot), value);
            assert!(verifies(&changed, &changed, &segments, slot, &value));
            assert!(!verifies(&changed, &file, &segments, slot, &value));
        }
        // The slot's magic is hashed: a changed byte of it, in the file and in memory alike.
        for in_magic in [at, at + SLOT_MAGIC_LEN - 1] {
            let mut changed = file.clone();
            changed[in_magic] ^= 1;
            assert!(!verifies(&changed, &changed, &segments, slot, &value));
        }

        // A byte in no read-only segment, as the writable segments and the section headers are:
        // the last byte of the file. Memory does not hold it, and the value catches it.
        let last = file.len() - 1;
        assert!(segments.as_slice().iter().all(|s| s.offset + s.filesz <= last as u64));
        let mut changed = file.clone();
        changed[last] ^= 1;
        assert!(!verifies(&changed, &file, &segments, slot, &value));
        // So do a byte more and a byte less.
        assert!(!verifies(&file[..last], &file, &segments, slot, &value));
        let longer = [&file[..], &[0]].concat();
        assert!(!verifies(&longer, &file, &segments, slot, &value));
    }

    #[test]
    fn a_read_only_segment_changed_in_memory_does_not_verify() {
        let (file, segments, slot) = this_file();
        let value = value_over_file(&file, slot);
        // The first and last byte of each read-only segment, in memory only: the file and its
        // value are right.
        for s in segments.as_slice().iter().filter(|s| s.filesz != 0) {
            for at in [s.offset, s.offset + s.filesz - 1] {
                let mut mapped = file.clone();
                mapped[usize::try_from(at).unwrap()] ^= 1;
                assert!(!verifies(&file, &mapped, &segments, slot, &value), "{at:#x}");
            }
        }
        // Memory that does not hold a segment whole.
        let last = segments.as_slice().last().unwrap();
        let cut = usize::try_from(last.offset + last.filesz).unwrap() - 1;
        assert!(!verifies(&file, &file[..cut], &segments, slot, &value));
    }
}
