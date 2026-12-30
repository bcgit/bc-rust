//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for SHA-3, and the status that gates
//! every function on the Keccak-p sponge on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the SHA-3 one and nothing else. FIPS 140-3 IG 10.3.A Resolution 3: "the
//! cryptographic module shall perform a CAST for one of the functions defined in FIPS 202
//! (SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256) or SP 800-185 (cSHAKE, KMAC,
//! TupleHash and ParallelHash), no matter how many of these functions the module may be designed
//! to use." Every one of them starts its sponge in `KeccakInternal::new`, or resumes it in
//! `deserialize_sha3_family_state`, so one status, checked in both, gates them all. The self-test
//! checks one fixed-length function and one extendable-output function: SHA3-256 and SHAKE128.
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KAT`]); no file is read. Each was copied from, and checked against,
//! the NIST ACVP-Server sample vectors (`gen-val/json-files/<algorithm>/internalProjection.json`)
//! at release v1.1.0.43, <https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.43>. Cite the
//! release with the ids: the sample files' `tcId`s change between releases.
//!
//! * `SHA3-256-2.0`, `tgId` 1, `tcId` 843: `msg` and `md`.
//! * `SHAKE-128-FIPS202`, `tgId` 1, `tcId` 53: `msg` and `md` (`outLen` 488 bits).
//!
//! # How the KAT reaches SHA-3 before SHA-3 is available
//!
//! The KAT drives the same `Hash` and `XOF` API an application would, on the same types
//! ([`SHA3_256`], [`SHAKE128`]), but makes them with the crate-private `new_ungated`, whose sponge
//! skips the gate and the error-state check. So no SHA-3-family object of the public API exists
//! before the self-test has passed, and the module entering the error state mid-run fails the
//! KAT's answer rather than panicking out of it.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answers. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! A sponge can be made, or resumed, only while the status reads `Passed` ([`passed`]). The first
//! one asked for before any run starts the self-test itself, so the CAST still runs before the
//! first use of SHA-3, and one asked for during the first run waits for it. A KMAC key's
//! constructor returns the refusal as `MACError::SelfTestNotPassed`, and `from_suspended` as
//! `SuspendableError::SelfTestNotPassed`. The other constructors are infallible, so there a
//! refusal panics ([`require_passed`]). A re-run reads `Passed` while it runs (IG 10.3.E
//! Resolution 5), so the functions stay available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};

use super::{SHA3_256, SHAKE128};

/// The SHA-3 self-test status, gating every function on the Keccak-p sponge. Only [`self_test`]
/// runs it.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::SHA3);

/// The two known answers; see the module docs for their sources.
#[derive(Clone, Copy)]
struct Kat {
    sha3_256_msg: [u8; 3],
    sha3_256_md: [u8; 32],
    shake128_msg: [u8; 3],
    shake128_md: [u8; 61],
}

/// The known answers [`self_test`] checks.
const KAT: Kat = Kat {
    // ACVP-Server v1.1.0.43, SHA3-256-2.0, tgId 1, tcId 843: msg, md.
    sha3_256_msg: [0x67, 0x79, 0xed],
    sha3_256_md: [
        0x4c, 0x24, 0xca, 0xf4, 0xfb, 0x1b, 0x38, 0x48, //
        0xe0, 0xad, 0x71, 0x86, 0x7d, 0xb6, 0xf2, 0xab, //
        0xf7, 0x3e, 0xb0, 0xa2, 0xda, 0x0a, 0x67, 0x0e, //
        0x34, 0xdb, 0x3f, 0xdf, 0x90, 0xab, 0x3a, 0x6f,
    ],
    // ACVP-Server v1.1.0.43, SHAKE-128-FIPS202, tgId 1, tcId 53 (outLen 488): msg, md.
    shake128_msg: [0xf6, 0x6d, 0xdf],
    shake128_md: [
        0x72, 0x3b, 0xb4, 0xd4, 0xa6, 0x62, 0xf8, 0x94, //
        0xf8, 0x8b, 0x96, 0x19, 0xcf, 0x29, 0x04, 0x78, //
        0x34, 0xd6, 0xa8, 0x3a, 0xda, 0x27, 0x80, 0xee, //
        0x0e, 0x57, 0xba, 0xde, 0xdd, 0xf8, 0x14, 0x70, //
        0x92, 0xb1, 0x46, 0x34, 0xae, 0xf4, 0xee, 0xf8, //
        0x39, 0x37, 0x05, 0x16, 0xaf, 0x45, 0x84, 0x8a, //
        0xfe, 0x50, 0xaf, 0x96, 0x28, 0x60, 0x90, 0xcf, //
        0xdd, 0xcf, 0x76, 0xfb, 0x9a,
    ],
};

/// Runs the SHA-3 self-test, which covers every SHA-3, SHAKE, cSHAKE, KMAC, TupleHash and
/// ParallelHash function: SHA3-256 and SHAKE128 of ACVP messages against their compiled-in
/// outputs. If it has not run when the first of those objects is made or resumed, that
/// constructor runs it, and panics if it fails. It may be run again at any time; once it has
/// passed, the functions stay available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if an output differs. The module is then in the error
///   state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the SHA-3 self-test waits for that run and
/// reports its result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::traits::HashOneShot;
/// use bouncycastle_digest::sha3::{SHA3_256, self_test, self_test_status};
///
/// self_test().expect("the SHA-3 self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// let digest = SHA3_256::hash(b"abc");
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        crate::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&KAT)))
}

/// Where the SHA-3 self-test, which gates every function on the Keccak-p sponge, stands. They can
/// be made only in [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading
/// while it runs. [`SelfTestStatus::Failed`] once any self-tested algorithm has failed.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every fresh SHA-3-family sponge is made through (`KeccakInternal::new`): [`passed`],
/// panicking on a refusal. The KAT's sponges do not come through here, so the run it may start
/// never re-enters it.
///
/// # Panics
/// Unless the self-test has passed: the constructors return no `Result` that could carry it.
pub(crate) fn require_passed() {
    if let Err(status) = passed() {
        crate::fips_gate::refuse("SHA-3", status);
    }
}

/// The gate of a call that can return the refusal (a KMAC key's constructor, `from_suspended`
/// through `deserialize_sha3_family_state`, and the HMAC gate over a SHA-3 hash), and the check
/// behind [`require_passed`]. It admits only in `Passed`. On first use (`NotRun`) it runs the
/// self-test itself, and while another thread's first run is in progress (`Running`) it waits for
/// that run; either way it then admits or refuses on the result. `Failed`, and the module error
/// state, refuse without running anything.
///
/// # Errors
/// The status, never `Passed`, if the self-test has not passed.
pub(crate) fn passed() -> Result<(), SelfTestStatus> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => crate::integrity::module_gate(),
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => crate::integrity::module_gate(),
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => Err(e.status()),
        },
        SelfTestStatus::Failed => Err(SelfTestStatus::Failed),
    }
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if both checks produce
/// their answers. Separate from the run so that the unit tests can check that a wrong answer
/// fails without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    sha3_256_matches(kat) && shake128_matches(kat)
}

/// Whether SHA3-256 of `kat.sha3_256_msg` is `kat.sha3_256_md`.
fn sha3_256_matches(kat: &Kat) -> bool {
    let mut hash = SHA3_256::new_ungated();
    hash.do_update(&kat.sha3_256_msg);
    let mut md = [0u8; 32];
    hash.do_final_out(&mut md) == md.len() && md == kat.sha3_256_md
}

/// Whether the first 61 bytes of SHAKE128 of `kat.shake128_msg` are `kat.shake128_md`.
fn shake128_matches(kat: &Kat) -> bool {
    let mut xof = SHAKE128::new_ungated();
    xof.do_update(&kat.shake128_msg);
    let mut md = [0u8; 61];
    xof.into_squeezer().do_output_final_out(&mut md) == md.len() && md == kat.shake128_md
}

// None of these tests touches the status or the module error state, which are process-global and
// shared with every other unit test of the crate: they check the answers through the checks. The
// status, the gate and the error state are tested by the `sha3_fips_*` integration tests, one
// binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answers_pass() {
        assert!(sha3_256_matches(&KAT));
        assert!(shake128_matches(&KAT));
        assert!(kat_matches(&KAT));
    }

    // Each check rejects a flipped bit in every byte of every value it compares or consumes, so no
    // byte of a vector is dead weight, and the KAT as a whole fails whichever check fails.
    #[test]
    fn every_changed_byte_fails_its_check_and_the_kat() {
        type Field = fn(&mut Kat) -> &mut [u8];
        let fields: [(&str, Field); 4] = [
            ("sha3_256_msg", |k| &mut k.sha3_256_msg),
            ("sha3_256_md", |k| &mut k.sha3_256_md),
            ("shake128_msg", |k| &mut k.shake128_msg),
            ("shake128_md", |k| &mut k.shake128_md),
        ];
        for (name, field) in fields {
            for i in 0..field(&mut KAT.clone()).len() {
                let mut bad = KAT;
                field(&mut bad)[i] ^= 1;
                let sha3 = name.starts_with("sha3");
                assert_eq!(
                    [sha3_256_matches(&bad), shake128_matches(&bad)],
                    [!sha3, sha3],
                    "{name}[{i}]"
                );
                assert!(!kat_matches(&bad), "{name}[{i}]");
            }
        }
    }
}
