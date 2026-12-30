//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for SHA-1, and the status that gates
//! every SHA-1 hash on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the SHA-1 one and nothing else: FIPS 140-3 IG 10.3.A Resolution 2 asks for a SHA-1
//! CAST of its own, which neither SHA-2 self-test stands in for.
//!
//! # Known-answer vector
//!
//! Compiled in as a constant ([`KAT`]); no file is read. Copied from, and checked against, CAVP
//! *SHA Test Vectors for Hashing Byte-Oriented Messages* (`shabytetestvectors.zip`, from
//! <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>):
//! file `SHA1ShortMsg.rsp`, `[L = 20]`, `Len = 24`: Msg and MD.
//!
//! # How the KAT reaches SHA-1 before SHA-1 is available
//!
//! The KAT drives the same `Hash` API an application would (`do_update`, `do_final_out`) and the
//! same compression function, on a [`SHA1`] made by the crate-private `new_ungated`, which skips
//! the gate in `new` and whose updates and finals skip the error-state check. So no hash made by
//! a public constructor exists before the self-test has passed, and the module entering the error
//! state mid-run fails the KAT's answer rather than panicking out of it.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answer. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! A hash can be created only while the status reads `Passed` ([`passed`]), and, in a program
//! built with `--cfg bouncycastle_fips_integrity`, only once the software integrity test has
//! passed too: the gate asks it after the CAST, so the self-test itself can run first at
//! power-on. The first hash asked for before any run starts the self-test itself, so the CAST
//! still runs before the first use of SHA-1, and a hash asked for during the first run waits for
//! it. The hash constructors are infallible, so there a refusal panics ([`require_passed`]);
//! `from_suspended`, and an HMAC key over SHA-1, return it as an error with the status
//! ([`passed`]). A re-run reads `Passed` while it runs (IG 10.3.E Resolution 5 lets a repeated
//! CAST run in the background), so hashes stay available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::traits::Hash;

use super::SHA1;

/// The SHA-1 self-test status, gating every SHA-1 hash. Only [`self_test`] runs it.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::SHA1);

/// A message and its digest.
#[derive(Clone, Copy)]
struct HashKat {
    msg: [u8; 3],
    md: [u8; 20],
}

/// CAVP SHA1ShortMsg.rsp, [L = 20], Len = 24: Msg, MD.
const KAT: HashKat = HashKat {
    msg: [0xdf, 0x4b, 0xd2],
    md: [
        0xbf, 0x36, 0xed, 0x5d, 0x74, 0x72, 0x7d, 0xfd, //
        0x5d, 0x78, 0x54, 0xec, 0x6b, 0x1d, 0x49, 0x46, //
        0x8d, 0x8e, 0xe8, 0xaa,
    ],
};

/// Runs the SHA-1 self-test: SHA-1 of a CAVP message (`SHA1ShortMsg.rsp`, `Len = 24`) against its
/// compiled-in digest. If it has not run when the first SHA-1 hash is made, the hash's
/// constructor runs it, and panics if it fails. It may be run again at any time; once it has
/// passed, the hashes stay available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if the digest differs. The module is then in the
///   error state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the SHA-1 self-test waits for that run and
/// reports its result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::traits::HashOneShot;
/// use bouncycastle_digest::sha1::{SHA1, self_test, self_test_status};
///
/// self_test().expect("the SHA-1 self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// let digest = SHA1::hash(b"abc");
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    STATUS.run(|| kat_matches(opaque(&KAT)))
}

/// Where the SHA-1 self-test stands. A SHA-1 hash can be created only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every SHA-1 hash is created through (`SHA1::new`, and so `Default` and the
/// one-shots): [`passed`], panicking on a refusal.
///
/// # Panics
/// Unless the self-test has passed, and, in a program built with
/// `--cfg bouncycastle_fips_integrity`, the software integrity test too: the hash constructors
/// return no `Result`.
pub(crate) fn require_passed() {
    if let Err(status) = passed() {
        #[cfg(bouncycastle_fips_integrity)]
        if crate::integrity::self_test_status() == SelfTestStatus::Failed
            && bouncycastle_core::fips::error_state()
                == Some(SelfTestedAlgorithm::SoftwareIntegrity)
        {
            panic!("SHA-1 cannot be used: {}", crate::integrity::FAILURE_HELP);
        }
        crate::fips_gate::refuse("SHA-1", status)
    }
}

/// The gate of a call that can return the refusal (`from_suspended`, and the HMAC gate over
/// SHA-1). Admits only in `Passed`, and, in a program built with
/// `--cfg bouncycastle_fips_integrity`, only once the software integrity test has passed too
/// (`crate::integrity`). On first use (`NotRun`) it runs the self-test itself, and
/// while another thread's first run is in progress (`Running`) it waits for that run; either way
/// it then admits or refuses on the result. `Failed`, and the module error state, refuse without
/// running anything. The KAT's hash does not come through here, so the run this starts never
/// re-enters it.
///
/// # Errors
/// The status, never `Passed`: the self-test's, or the one an integrity test refused with.
pub(crate) fn passed() -> Result<(), SelfTestStatus> {
    match STATUS.get() {
        SelfTestStatus::Passed => {}
        // `Failed`: the run failed, or the module entered the error state meanwhile.
        SelfTestStatus::NotRun | SelfTestStatus::Running => {
            self_test().map_err(|_| STATUS.get())?
        }
        SelfTestStatus::Failed => return Err(SelfTestStatus::Failed),
    }
    // The SHA-1 self-test runs first at power-on and needs nothing of the software integrity
    // test, which does not use SHA-1; the integrity test gates the SHA-1 services here, after
    // the CAST, as it gates the SHA-2 hashes.
    #[cfg(bouncycastle_fips_integrity)]
    crate::integrity::require_passed().map_err(|e| e.status())?;
    Ok(())
}

/// Whether SHA-1 of `kat.msg` is `kat.md`.
fn kat_matches(kat: &HashKat) -> bool {
    let mut hash = SHA1::new_ungated();
    hash.do_update(&kat.msg);
    let mut md = [0u8; 20];
    hash.do_final_out(&mut md) == md.len() && md == kat.md
}

// Neither test touches the status or the module error state, which are process-global and shared
// with every other unit test of the crate: they check the answer through the check. The status,
// the gate and the error state are tested by the `sha1_fips_*` integration tests, one binary per
// scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    // The check rejects a flipped bit in every byte of the message and the digest, so no byte of
    // the vector is dead weight.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..KAT.msg.len() + KAT.md.len() {
            let mut bad = KAT;
            match i.checked_sub(bad.msg.len()) {
                None => bad.msg[i] ^= 1,
                Some(j) => bad.md[j] ^= 1,
            }
            assert!(!kat_matches(&bad), "byte {i}");
        }
    }
}
