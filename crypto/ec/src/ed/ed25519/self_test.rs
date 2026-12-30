//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for Ed25519, the status that gates the
//! module's Ed25519 and Ed25519ph services on it, and the pair-wise consistency test on every key
//! pair they generate. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the Ed25519 one and nothing else. FIPS 140-3 IG 10.3.A Resolution 10 asks for "an
//! EdDSA digital signature generation CAST" and "an EdDSA digital signature verification CAST".
//! Pure Ed25519 is tested and covers Ed25519ph, by Note11: "If both EdDSA and HashEdDSA are
//! implemented, a CAST on either one of them is sufficient to meeting the CAST requirements for
//! both." It does not cover Ed448: Note12, "If both curves Ed25519 and Ed448 are supported (i.e.,
//! within EdDSA and/or HashEdDSA), CAST(s) shall cover both curves."
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied by script from the NIST ACVP-Server
//! `gen-val/json-files` at release v1.1.0.43 (the ids change between releases),
//! `internalProjection.json` of:
//!
//! * `EDDSA-SigGen-1.0`, `tgId` 1 (ED-25519, not pre-hash), `tcId` 1: signature generation;
//! * `EDDSA-SigVer-1.0`, `tgId` 1 (ED-25519, not pre-hash), `tcId` 1 (`testPassed: true`):
//!   verification;
//! * `EDDSA-SigVer-1.0`, `tgId` 1, `tcId` 4 (`testPassed: false`, `"reason": "modify message"`): a
//!   signature the verifier must reject. Resolution 10 does not ask for it; without it, a
//!   verifier that accepted everything would pass the self-test.
//!
//! bc-test-data holds the `EDDSA-SigVer-1.0` set as its `prompt.json` and `expectedResults.json`,
//! which give `testPassed` and not the reason: that is in the ACVP-Server's file alone.
//!
//! # How the KAT reaches Ed25519 before it is available
//!
//! The KAT runs the decoding, signing and verifying of the key types an application uses, through
//! the crate-private functions their gated entry points call once admitted. SHA-512 comes from
//! `bouncycastle-digest`, through that crate's public, gated type, which this crate cannot bypass;
//! so [`self_test`] runs the SHA-512 self-test first if it has not passed, and reports a failure
//! of it as that algorithm's. If another thread puts the module in the error state while the KAT
//! runs, the KAT's next hash panics; the status is `Failed` either way.
//!
//! # The status and the gate
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answers. A failure, of the self-test or of a pair-wise consistency test,
//! puts the whole module in the error state through `bouncycastle_core::fips::enter_error_state`,
//! for the life of the process.
//!
//! # The pair-wise consistency test
//!
//! IG 10.3.A Additional Comment 1: "a pairwise consistency test (PCT) shall be conducted for every
//! generated public and private key pair for the applicable approved algorithm (per ISO/IEC
//! 19790:2012 Section 7.10.3.3)", "consistent with the intended use of the keys" when that is
//! known. An Ed25519 key pair is a signing pair, so the test signs a fixed message under the new
//! private key and verifies the signature under the new public key
//! ([`pairwise_consistency_test`]), before key generation returns the pair.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    error_state, opaque,
};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_digest::sha2::{sha512_self_test, sha512_self_test_status};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;

use super::keys::{Ed25519PrivateKey, Ed25519PublicKey};
use super::scheme::{PK_LEN, SIG_LEN, SK_LEN};

/// The Ed25519 self-test status. Only [`self_test`] runs it, so only the Ed25519 KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::Ed25519);

/// The signature of a message under a private key.
#[derive(Clone, Copy)]
struct SigGenKat {
    d: [u8; SK_LEN],
    msg: [u8; 128],
    sig: [u8; SIG_LEN],
}

/// A public key, a message and a signature for the verifier: one it accepts, or one it rejects.
#[derive(Clone, Copy)]
struct SigVerKat {
    q: [u8; PK_LEN],
    msg: [u8; 128],
    sig: [u8; SIG_LEN],
}

/// The three known answers.
#[derive(Clone, Copy)]
struct Kat {
    siggen: SigGenKat,
    /// A signature that verifies.
    sigver: SigVerKat,
    /// A signature that does not.
    sigver_reject: SigVerKat,
}

/// The Ed25519 known answers.
const KAT: Kat = Kat { siggen: SIGGEN, sigver: SIGVER, sigver_reject: SIGVER_REJECT };

/// ACVP `EDDSA-SigGen-1.0`, `tgId` 1 (ED-25519, not pre-hash), `tcId` 1: the group's `d`,
/// `message`, `signature`.
const SIGGEN: SigGenKat = SigGenKat {
    d: [
        0x60, 0xb9, 0xc5, 0x7e, 0xa6, 0x05, 0xc9, 0x14, //
        0x76, 0x56, 0x88, 0x37, 0x81, 0xed, 0x28, 0xc8, //
        0x47, 0x68, 0x2f, 0xaa, 0x3c, 0x7a, 0xd8, 0xfb, //
        0xe2, 0xfd, 0x9d, 0xaf, 0x26, 0x3c, 0x80, 0x3c,
    ],
    msg: [
        0xf4, 0x95, 0x66, 0x0a, 0x1f, 0xc6, 0xa5, 0x91, //
        0xb0, 0xe2, 0xfb, 0x90, 0x57, 0x4e, 0x3a, 0x28, //
        0xe4, 0x85, 0x15, 0x2e, 0xcf, 0x6c, 0x57, 0x45, //
        0xc1, 0x37, 0xe2, 0xc5, 0x3e, 0x61, 0x98, 0x32, //
        0xd5, 0x8a, 0x5f, 0x10, 0x1b, 0x3e, 0xea, 0xf8, //
        0x88, 0x87, 0xdf, 0x15, 0x52, 0xab, 0x16, 0x61, //
        0x3e, 0x87, 0xaa, 0x4f, 0x38, 0xc9, 0x14, 0x53, //
        0xa5, 0x82, 0x48, 0x09, 0xbe, 0x2e, 0x19, 0x8f, //
        0xf8, 0x4e, 0x3c, 0x6e, 0xaf, 0x79, 0xaf, 0x8f, //
        0xd4, 0x4e, 0xf7, 0xe4, 0xc0, 0xfd, 0xc7, 0x09, //
        0x41, 0xa0, 0xf4, 0x57, 0xf1, 0x90, 0x80, 0x11, //
        0xf8, 0x0e, 0x89, 0xcb, 0xce, 0xbe, 0x47, 0x80, //
        0x6c, 0x9f, 0x13, 0x1a, 0xb5, 0x58, 0x01, 0x32, //
        0xde, 0x9b, 0xe0, 0xb9, 0xdb, 0x0d, 0x62, 0x2f, //
        0x4d, 0x16, 0xc8, 0x05, 0xae, 0x85, 0x2f, 0x0b, //
        0x68, 0xf1, 0xc6, 0xb1, 0xab, 0x8e, 0x2b, 0xb4,
    ],
    sig: [
        0xf9, 0x59, 0x38, 0x59, 0x64, 0x0f, 0xd4, 0x7f, //
        0xa3, 0xa6, 0x7f, 0x6c, 0xf0, 0x01, 0x84, 0xb9, //
        0x69, 0x6a, 0x29, 0x28, 0xf0, 0x01, 0x3a, 0x72, //
        0x41, 0x13, 0x25, 0xd7, 0x35, 0x6a, 0xf7, 0x24, //
        0x60, 0xc2, 0x6d, 0xde, 0xb3, 0xb6, 0xa6, 0xc1, //
        0xbc, 0x89, 0x22, 0x41, 0x79, 0xf7, 0x2f, 0x75, //
        0xc8, 0xe3, 0xbe, 0x6d, 0x2f, 0x9e, 0xf6, 0x00, //
        0x2f, 0x29, 0xbc, 0xe6, 0x80, 0xc0, 0xb2, 0x03,
    ],
};

/// ACVP `EDDSA-SigVer-1.0`, `tgId` 1 (ED-25519, not pre-hash), `tcId` 1 (`testPassed: true`): `q`,
/// `message`, `signature`.
const SIGVER: SigVerKat = SigVerKat {
    q: [
        0x74, 0x5e, 0xa9, 0x2e, 0x8a, 0x78, 0x5d, 0xd7, //
        0xbf, 0x72, 0xf7, 0x0b, 0x3c, 0xad, 0x17, 0xbe, //
        0x04, 0xf9, 0x66, 0xf3, 0x3d, 0xfb, 0x83, 0x82, //
        0xaa, 0x78, 0x56, 0x30, 0x5a, 0x61, 0xd9, 0x7a,
    ],
    msg: [
        0xdb, 0x37, 0xc7, 0xa0, 0x1f, 0x65, 0x34, 0xe7, //
        0x62, 0xec, 0xf8, 0x1f, 0x2c, 0x27, 0x29, 0x46, //
        0x67, 0x21, 0x5c, 0x9e, 0xa6, 0x99, 0x80, 0x8c, //
        0xf8, 0xc6, 0x1e, 0xfd, 0x86, 0x47, 0x5d, 0x70, //
        0x36, 0xb5, 0x2c, 0xcf, 0x09, 0x58, 0x7f, 0x5f, //
        0xdb, 0x24, 0xb6, 0x76, 0xeb, 0xaf, 0xcd, 0xe7, //
        0x08, 0xa6, 0x17, 0x88, 0x67, 0x94, 0xbf, 0x08, //
        0x06, 0xd1, 0xf8, 0x9e, 0xc5, 0x0f, 0x0b, 0x18, //
        0x62, 0xe4, 0xcf, 0xf9, 0x0e, 0x32, 0xec, 0x7e, //
        0xaa, 0xc3, 0x32, 0x66, 0xa2, 0x87, 0x5d, 0xf0, //
        0x65, 0xe3, 0x0c, 0x92, 0x60, 0xbf, 0x55, 0x05, //
        0xaf, 0x3b, 0x01, 0xf6, 0xd7, 0x29, 0x23, 0x0d, //
        0x8b, 0x58, 0xfe, 0x49, 0xa0, 0x32, 0xcb, 0x15, //
        0x38, 0x77, 0x48, 0xbc, 0x99, 0x6f, 0x44, 0x08, //
        0xc7, 0xcf, 0xc8, 0xe8, 0x1d, 0x97, 0x71, 0x60, //
        0x2d, 0x6f, 0x2c, 0xd9, 0x48, 0x25, 0xf6, 0xf3,
    ],
    sig: [
        0x19, 0x02, 0x95, 0x50, 0x2c, 0xa3, 0x0a, 0x54, //
        0xfc, 0xe8, 0x2d, 0x67, 0xed, 0x8f, 0x18, 0xb8, //
        0x9f, 0x0b, 0x30, 0x07, 0x69, 0xbb, 0xef, 0x8d, //
        0xd4, 0x2f, 0x4b, 0xa7, 0x52, 0x60, 0x65, 0x82, //
        0x46, 0x91, 0x6a, 0x61, 0x91, 0x39, 0x18, 0x15, //
        0x11, 0x19, 0x32, 0xce, 0x1f, 0xdf, 0xae, 0x70, //
        0x54, 0x74, 0x43, 0x4d, 0x11, 0xea, 0x4e, 0x8b, //
        0x7d, 0xb0, 0x2e, 0x8a, 0xe4, 0x7d, 0x9b, 0x00,
    ],
};

/// ACVP `EDDSA-SigVer-1.0`, `tgId` 1 (ED-25519, not pre-hash), `tcId` 4 (`testPassed: false`,
/// `"reason": "modify message"`): `q`, `message`, `signature`. The key and `R` decode and `S` is
/// below the group order, so it is the verification equation that rejects the signature; in the
/// group's "modify s" case `S` is out of range, and the equation is never reached.
const SIGVER_REJECT: SigVerKat = SigVerKat {
    q: [
        0xff, 0x6d, 0xe1, 0x8f, 0x3f, 0xaa, 0x19, 0xfd, //
        0x5d, 0xe7, 0xcd, 0x5e, 0xd8, 0x80, 0xfe, 0xc3, //
        0xf2, 0x96, 0x49, 0xdd, 0xab, 0x0c, 0x3c, 0x03, //
        0xf0, 0x9e, 0x21, 0xbd, 0x5b, 0x73, 0x7e, 0x52,
    ],
    msg: [
        0xaf, 0x3b, 0x10, 0x77, 0x34, 0x4a, 0x64, 0xd0, //
        0x7b, 0xc6, 0xbe, 0x08, 0xc5, 0x9b, 0xcd, 0xdc, //
        0x58, 0x69, 0x28, 0xe2, 0xa4, 0xe9, 0xd5, 0x31, //
        0xc6, 0x76, 0x8f, 0x6c, 0x9c, 0x7b, 0x2d, 0x26, //
        0xfd, 0xf6, 0x50, 0xc7, 0x6b, 0x30, 0x50, 0x26, //
        0xa8, 0x2a, 0x39, 0xf5, 0x52, 0x66, 0x9c, 0x40, //
        0x03, 0xb9, 0x90, 0xa3, 0xfa, 0x6d, 0xc7, 0xff, //
        0x02, 0x7b, 0xa8, 0x84, 0x70, 0x0d, 0xfb, 0xb5, //
        0xbc, 0x10, 0x6e, 0x62, 0xdb, 0xd0, 0x96, 0xe8, //
        0x0c, 0x23, 0x50, 0x6b, 0xe9, 0xd8, 0xac, 0x6e, //
        0xfb, 0xff, 0x79, 0x97, 0x31, 0xe9, 0x36, 0x6c, //
        0x58, 0x2b, 0x97, 0x01, 0x19, 0x5c, 0x49, 0xf8, //
        0x96, 0x22, 0xcd, 0xfe, 0xd4, 0x97, 0x40, 0x7d, //
        0x50, 0xc2, 0x8c, 0x31, 0xd9, 0x1f, 0x2b, 0x9a, //
        0x7d, 0xc2, 0xe1, 0xb9, 0x06, 0x91, 0xd7, 0x89, //
        0x0f, 0x43, 0xf9, 0x1b, 0x4d, 0xe6, 0xab, 0x99,
    ],
    sig: [
        0xf0, 0x9c, 0x90, 0x88, 0x56, 0x03, 0x68, 0xd5, //
        0x15, 0x11, 0x39, 0x69, 0x57, 0x6f, 0xfa, 0x22, //
        0xdd, 0x72, 0x6d, 0x9a, 0xc8, 0x40, 0xfa, 0xe1, //
        0xce, 0x1b, 0x26, 0x68, 0xd3, 0x1b, 0xc6, 0x40, //
        0xb9, 0x7a, 0xec, 0x9a, 0xf4, 0x05, 0xb9, 0x6b, //
        0x49, 0xa6, 0x1a, 0x98, 0xf3, 0xba, 0x3d, 0x4b, //
        0xc2, 0x48, 0x69, 0xc5, 0x9d, 0x78, 0xf1, 0x56, //
        0x0b, 0x97, 0xdf, 0x57, 0x52, 0x08, 0x74, 0x0d,
    ],
};

/// The message the pair-wise consistency test signs; any message would do.
// `dev_scripts/ecdsa_stack_harness/src/ed.rs` has a copy, which changes with it.
const PCT_MESSAGE: &[u8] = b"bouncycastle-ec Ed25519 pair-wise consistency test";

/// The answers [`self_test`] runs against: [`KAT`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="ed25519"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where the answer of each of
/// the three checks is wrong: one bit of the signature to generate, one bit of the message of the
/// signature to accept, and, as the signature to reject, the one that verifies. The self-test
/// then fails as it would on a fault in the implementation, and each check fails by itself (the
/// unit test `every_check_fails_on_the_corrupted_answers`).
#[cfg(not(bouncycastle_fips_corrupt_kat = "ed25519"))]
const SELF_TEST_KAT: Kat = KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "ed25519")]
const SELF_TEST_KAT: Kat = {
    let mut kat = KAT;
    kat.siggen.sig[0] ^= 0x01;
    kat.sigver.msg[0] ^= 0x01;
    kat.sigver_reject = KAT.sigver;
    kat
};

/// Runs the Ed25519 self-test: signature generation and verification, each against a compiled-in
/// known answer, and the verification of a compiled-in signature that must be rejected, after the
/// SHA-512 self-test if that has not passed. It covers Ed25519ph too. If it has not run when
/// Ed25519 is first used, that use runs it. It may be run again at any time; once it has passed,
/// Ed25519 stays available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-512 self-test's error, naming that algorithm, if it had not passed and fails now.
///   The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if a signature differs or does not verify, or the
///   one that must be rejected is accepted. The module is then in the error state, and every
///   self-tested algorithm in [`SelfTestStatus::Failed`], until the program restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the Ed25519 self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_ec::ed25519::{self_test, self_test_status};
///
/// self_test().expect("the Ed25519 self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The KAT's hashes go through their own gate, which would run their self-test on first use
    // too, but panic inside this KAT if it failed. Run first, a failure is an error naming its
    // algorithm. In the error state the cell refuses by itself, naming Ed25519.
    if error_state().is_none() && sha512_self_test_status() != SelfTestStatus::Passed {
        sha512_self_test()?;
    }
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed.
    #[cfg(bouncycastle_fips_integrity)]
    if error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&SELF_TEST_KAT)))
}

/// Where the Ed25519 self-test stands. Ed25519 and Ed25519ph can be used only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only Ed25519.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate of every Ed25519 and Ed25519ph service (key generation, the decoding of a private
/// key, the public key, the key-pair check, signing and verifying). It admits only in `Passed`,
/// and otherwise gives the status it refuses with. On first use (`NotRun`) it runs the self-test
/// itself, and while another thread's first run is in progress (`Running`) it waits for that
/// run; either way it then admits or refuses on the result. `Failed`, and the module error
/// state, refuse without running anything. The KAT does not come through here, so the run this
/// starts never re-enters it.
pub(super) fn require_passed() -> Result<(), SelfTestStatus> {
    match STATUS.get() {
        SelfTestStatus::Passed => {}
        SelfTestStatus::NotRun | SelfTestStatus::Running => {
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            self_test().map_err(SelfTestError::status)?
        }
        SelfTestStatus::Failed => return Err(SelfTestStatus::Failed),
    }
    // Its own self-test has passed: the module-wide gate holds the call while the software
    // integrity test runs again.
    bouncycastle_digest::integrity::module_gate()
}

/// The pair-wise consistency test on a key pair key generation has just made: `Ok` if a signature
/// of [`PCT_MESSAGE`] under `sk` verifies under `pk`. Otherwise the module enters the error
/// state, naming Ed25519, and the pair must not be used.
pub(super) fn pairwise_consistency_test(
    sk: &Ed25519PrivateKey,
    pk: &Ed25519PublicKey,
) -> Result<(), SignatureError> {
    if signs_and_verifies(sk, pk) {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::Ed25519);
        Err(SignatureError::ConsistencyCheckFailed)
    }
}

/// What the stack wipe overwrites, in 64-bit words, after the pair-wise consistency test: 9216
/// bytes. Unwiped, key generation with the test writes to at most 6976 bytes below its call
/// under rustc 1.88 and 6512 under 1.100 and 1.101, and the least wipe that leaves nothing is
/// 6336 bytes under 1.88 and at most 5888 under the other two (x86-64,
/// `dev_scripts/ecdsa_stack_harness` with its `fips` feature and the wipe's margin at 0; arm64
/// is still to be measured).
const PCT_STACK_WORDS: usize = 1152;

/// Whether a signature of [`PCT_MESSAGE`] under `sk` is made and verifies under `pk`. All of it
/// in a frame whose stack is overwritten afterwards: the signature is made from the private key
/// and goes to no one, so neither it nor what verification computes from it is left behind.
fn signs_and_verifies(sk: &Ed25519PrivateKey, pk: &Ed25519PublicKey) -> bool {
    in_wiped_frame_scaled::<u64, 0, PCT_STACK_WORDS, _>(|| {
        let mut sig = [0u8; SIG_LEN];
        sk.sign_ungated(PCT_MESSAGE, &mut sig).is_ok()
            && pk.verify_ungated(PCT_MESSAGE, &sig).is_ok()
    })
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    siggen_matches(&kat.siggen) && sigver_accepts(&kat.sigver) && sigver_rejects(&kat.sigver_reject)
}

/// FIPS 186-5 Section 7.6: the signature of `kat.msg` under `kat.d` is `kat.sig`.
fn siggen_matches(kat: &SigGenKat) -> bool {
    let mut sk = Ed25519PrivateKey::zeroized();
    let mut sig = [0u8; SIG_LEN];
    Ed25519PrivateKey::fill_from_bytes(&kat.d, &mut sk).is_ok()
        && sk.sign_ungated(&kat.msg, &mut sig).is_ok()
        && sig == kat.sig
}

/// FIPS 186-5 Section 7.7: `kat.sig` verifies over `kat.msg` under `kat.q`.
fn sigver_accepts(kat: &SigVerKat) -> bool {
    sigver(kat) == Some(Ok(()))
}

/// FIPS 186-5 Section 7.7: `kat.sig` is rejected over `kat.msg` under `kat.q`, by the verifier, as
/// a signature that does not verify. Not `!sigver_accepts`: a key that does not decode never
/// reaches the verifier, so its refusal is no rejection, and would let a verifier that accepts
/// everything pass.
fn sigver_rejects(kat: &SigVerKat) -> bool {
    sigver(kat) == Some(Err(SignatureError::SignatureVerificationFailed))
}

/// What the verifier says of `kat.sig` over `kat.msg` under `kat.q`, or `None` if that is not a
/// public key.
fn sigver(kat: &SigVerKat) -> Option<Result<(), SignatureError>> {
    let pk = Ed25519PublicKey::from_bytes(&kat.q).ok()?;
    Some(pk.verify_ungated(&kat.msg, &kat.sig))
}

// None of these tests fails STATUS or enters the module error state, which are process-global and
// shared with every other unit test of the crate, except in a child process: a failed pair-wise
// consistency test enters the error state, and only the crate can hand key generation's last
// step a pair that does not belong together, so the last test re-runs this test binary for the
// `#[ignore]`d one after it. The status, the gates and the error state are otherwise tested by the
// `ed25519_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::keys::{accept_generated, keygen, keygen_tested};
    use super::*;
    use bouncycastle_rng::HashDRBG_SHA512;
    use std::string::String;

    fn decoded(d: &[u8; SK_LEN]) -> Ed25519PrivateKey {
        let mut sk = Ed25519PrivateKey::zeroized();
        Ed25519PrivateKey::fill_from_bytes(d, &mut sk).unwrap();
        sk
    }

    #[test]
    fn the_known_answers_pass() {
        assert!(kat_matches(&KAT));
    }

    // Each check rejects a flipped bit in every byte of its vector, so no byte is dead weight, and
    // `kat_matches` fails if any one of them does.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..SK_LEN + 128 + SIG_LEN {
            let mut bad = KAT;
            flip(&mut [&mut bad.siggen.d, &mut bad.siggen.msg, &mut bad.siggen.sig], i);
            assert!(!siggen_matches(&bad.siggen), "SigGen byte {i}");
            assert!(!kat_matches(&bad), "SigGen byte {i}");
        }
        for i in 0..PK_LEN + 128 + SIG_LEN {
            let mut bad = KAT;
            flip(&mut [&mut bad.sigver.q, &mut bad.sigver.msg, &mut bad.sigver.sig], i);
            assert!(!sigver_accepts(&bad.sigver), "SigVer byte {i}");
            assert!(!kat_matches(&bad), "SigVer byte {i}");
        }
    }

    // The signature that must be rejected: a flipped byte of it is still rejected, so the test
    // above cannot show that the check is live. A signature that verifies in its place fails the
    // KAT, as a verifier that accepts everything would.
    #[test]
    fn an_accepted_signature_in_the_rejected_slot_fails() {
        assert!(sigver_rejects(&KAT.sigver_reject));
        assert!(!sigver_accepts(&KAT.sigver_reject));
        assert!(!sigver_rejects(&KAT.sigver));
        let mut bad = KAT;
        bad.sigver_reject = KAT.sigver;
        assert!(!kat_matches(&bad));
    }

    // The answers of a fault-induction build are wrong for every check, so the self-test of
    // such a build fails whichever check it reaches first. The checks are run from here, not
    // through the gate, so the module does not enter the error state under them.
    #[cfg(bouncycastle_fips_corrupt_kat = "ed25519")]
    #[test]
    fn every_check_fails_on_the_corrupted_answers() {
        assert!(!siggen_matches(&SELF_TEST_KAT.siggen));
        assert!(!sigver_accepts(&SELF_TEST_KAT.sigver));
        assert_eq!(
            sigver(&SELF_TEST_KAT.sigver),
            Some(Err(SignatureError::SignatureVerificationFailed))
        );
        assert!(!sigver_rejects(&SELF_TEST_KAT.sigver_reject));
        assert_eq!(sigver(&SELF_TEST_KAT.sigver_reject), Some(Ok(())));
        assert!(!kat_matches(&SELF_TEST_KAT));
    }

    // Only the verifier's own rejection counts: a key that does not decode never reaches it. The
    // key here is y = 0, a point of order 4.
    #[test]
    fn a_key_that_does_not_decode_is_no_rejection() {
        let mut bad = KAT;
        bad.sigver_reject.q = [0; PK_LEN];
        assert_eq!(sigver(&bad.sigver_reject), None);
        assert!(!sigver_rejects(&bad.sigver_reject));
        assert!(!kat_matches(&bad));
    }

    #[test]
    fn the_consistency_check_tells_pairs_apart() {
        let (sk, other) = (decoded(&KAT.siggen.d), decoded(&[1; SK_LEN]));
        let pk = sk.pub_key_ungated().unwrap();
        assert!(signs_and_verifies(&sk, &pk));
        assert!(!signs_and_verifies(&other, &pk));
        assert!(!signs_and_verifies(&Ed25519PrivateKey::zeroized(), &pk), "signs nothing");
    }

    // Key generation hands back the public key its consistency test checked. Its gate runs the
    // self-test, which moves STATUS only to `Passed`, where no other test of this binary is
    // affected.
    #[test]
    fn key_generation_runs_the_pct() {
        let mut rng = HashDRBG_SHA512::new_from_os();
        let mut sk = Ed25519PrivateKey::zeroized();
        let tested = keygen_tested(&mut rng, &mut sk).unwrap();
        assert_eq!(tested, Some(sk.pub_key_ungated().unwrap()), "the test ran on this pair");
    }

    #[test]
    fn a_failed_pct_in_key_generation_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "ed::ed25519::self_test::tests::child_a_failed_pct_enters_the_error_state",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("1 passed"), "{stdout}");
    }

    /// Run by [`a_failed_pct_in_key_generation_enters_the_error_state`] in a process of its own.
    #[test]
    #[ignore = "enters the process-wide error state; run in its own process by the test above"]
    fn child_a_failed_pct_enters_the_error_state() {
        let mut rng = HashDRBG_SHA512::new_from_os();
        let (pk, _) = keygen(&mut rng).unwrap();
        // Key generation's last step, handed the new public key with another private key.
        let mut other = decoded(&KAT.siggen.d);
        assert_eq!(accept_generated(&mut other, &pk), Err(SignatureError::ConsistencyCheckFailed));
        assert!(other == Ed25519PrivateKey::zeroized(), "the refused key is zeroized");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::Ed25519));
        assert_eq!(self_test_status(), SelfTestStatus::Failed);
        assert_eq!(
            keygen(&mut rng).err(),
            Some(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed))
        );
    }

    /// Flips the low bit of byte `i` of the fields taken end to end.
    fn flip(fields: &mut [&mut [u8]], mut i: usize) {
        for field in fields {
            if i < field.len() {
                field[i] ^= 1;
                return;
            }
            i -= field.len();
        }
        panic!("byte {i} past the end");
    }
}
