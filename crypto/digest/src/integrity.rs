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
//! # The module-wide gate
//!
//! [`module_gate`] and [`require_module_gate`] are the gate of every service of the module that
//! has no self-test of its own (SM3, RIPEMD, BLAKE2, BLAKE3, PBKDF2, scrypt, HMAC or a KDF over
//! such a hash or over a hash from another crate; and, in the other crates of the module, the
//! ciphers and curves with no CAST). The requirement is AS03.07 (NIST SP 800-140, March 2020,
//! Section 6.3), quoted in the `bouncycastle-fips` crate docs: data output is inhibited during
//! the pre-operational self-tests and in the error state, with no exception for a service that
//! is not an approved one. So the gate admits
//!
//! * unless the module is in the error state (`bouncycastle_core::fips::error_state`), and,
//! * in a program built with `--cfg bouncycastle_fips_integrity`, only once the software
//!   integrity test has passed: the first call runs it, as the gate of a self-tested algorithm
//!   does, and a call made while another thread runs it, for the first time or again
//!   (`self_test`), waits for that run.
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

/// What to do when the software integrity test fails, for a program to print with the error: the
/// value in its slot is not the binary HMAC of its file, or none was written.
pub const FAILURE_HELP: &str = "the FIPS 140-3 software integrity test failed: the program's \
    file does not match the value written into it, or none was written. If it has \
    just been built or stripped, write the value with `cargo run -p bouncycastle-fips \
    --example install_integrity_hmac -- <program>` in a bc-rust checkout (`cargo bc-fips \
    install <program>` does not write this format yet); otherwise the file has changed since the value was written, and \
    should be replaced, not installed again. The test passes only in an executable: a shared \
    object that holds the module cannot pass it";

/// The module-wide gate of a service with no self-test of its own, for a call that can return
/// the refusal: `Ok` unless the module is in the error state, and, in a program built with
/// `--cfg bouncycastle_fips_integrity`, only once the software integrity test has passed. The
/// first call in such a program runs the test (and the SHA-512 and HMAC self-tests it is built
/// on); a call made while another thread runs it waits for that run. See
/// [the module docs](self#the-module-wide-gate) for where it is called.
///
/// # Errors
/// [`SelfTestStatus::Failed`] if the module is in the error state or the software integrity test
/// has failed, for the caller to wrap in its own error's `SelfTestNotPassed`.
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
    test::require_passed().map_err(|_| SelfTestStatus::Failed)?;
    Ok(())
}

/// [`module_gate`] for a constructor that returns no `Result`, of the service named `service`.
///
/// # Panics
/// If the gate refuses, naming `service` and the cause: the algorithm whose failure put the
/// module in the error state, or, for a failed software integrity test, [`FAILURE_HELP`].
/// `bouncycastle_fips::power_on_self_tests()` at startup reports either as an `Err` instead.
pub fn require_module_gate(service: &str) {
    if module_gate().is_err() {
        refuse_service(service);
    }
}

/// The panic of [`require_module_gate`]. A refusal means the module is in the error state: a
/// failed integrity test enters it.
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
        None => panic!("{service} cannot be used: the FIPS 140-3 module gate refused it"),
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
/// built with the `cfg`, that program's own integrity test has not passed.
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
    let key = key::<SHA512>().expect("the HMAC-SHA-512 self-test has passed");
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
    /// software integrity test has passed. On first use (`NotRun`) it runs the test, and while
    /// another thread's run is in progress (`Running`), the first or a later one, it waits for
    /// that run.
    ///
    /// # Errors
    /// [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`] if the test has failed or
    /// the module is in the error state, or the error of the run this started.
    pub fn require_passed() -> Result<(), SelfTestError> {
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

        // A file that ends inside a read-only segment, even with the value of what was read.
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
