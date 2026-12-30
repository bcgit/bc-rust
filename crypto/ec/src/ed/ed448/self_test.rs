//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for Ed448, the status that gates the
//! module's Ed448 and Ed448ph services on it, and the pair-wise consistency test on every key
//! pair they generate. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the Ed448 one and nothing else. FIPS 140-3 IG 10.3.A Resolution 10 asks for "an
//! EdDSA digital signature generation CAST" and "an EdDSA digital signature verification CAST".
//! Pure Ed448 is tested and covers Ed448ph, by Note11: "If both EdDSA and HashEdDSA are
//! implemented, a CAST on either one of them is sufficient to meeting the CAST requirements for
//! both." Ed25519 has a self-test of its own, and with this one both curves are covered, as
//! Note12 asks: "If both curves Ed25519 and Ed448 are supported (i.e., within EdDSA and/or
//! HashEdDSA), CAST(s) shall cover both curves."
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied by script from the NIST ACVP-Server
//! `gen-val/json-files` at release v1.1.0.43 (the ids change between releases),
//! `internalProjection.json` of:
//!
//! * `EDDSA-SigGen-1.0`, `tgId` 3 (ED-448, not pre-hash), `tcId` 25: signature generation, under a
//!   context of 8 bytes, the shortest of the group;
//! * `EDDSA-SigVer-1.0`, `tgId` 3 (ED-448, not pre-hash), `tcId` 14 (`testPassed: true`):
//!   verification, under the empty context, as every case of that set is;
//! * `EDDSA-SigVer-1.0`, `tgId` 3, `tcId` 12 (`testPassed: false`, `"reason": "modify message"`): a
//!   signature the verifier must reject. Resolution 10 does not ask for it; without it, a
//!   verifier that accepted everything would pass the self-test.
//!
//! bc-test-data holds the `EDDSA-SigVer-1.0` set as its `prompt.json` and `expectedResults.json`,
//! which give `testPassed` and not the reason: that is in the ACVP-Server's file alone.
//!
//! # How the KAT reaches Ed448 before it is available
//!
//! The KAT runs the decoding, signing and verifying of the key types an application uses, through
//! the crate-private functions their gated entry points call once admitted. SHAKE256 comes from
//! `bouncycastle-digest`, through that crate's public, gated type, which this crate cannot bypass;
//! so [`self_test`] runs the SHA-3 self-test, which covers it, first if it has not passed, and
//! reports a failure of it as that algorithm's. If another thread puts the module in the error
//! state while the KAT runs, the KAT's next hash panics; the status is `Failed` either way.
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
//! known. An Ed448 key pair is a signing pair, so the test signs a fixed message under the new
//! private key and verifies the signature under the new public key
//! ([`pairwise_consistency_test`]), before key generation returns the pair.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    error_state, opaque,
};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_digest::sha3;
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;

use super::keys::{Ed448PrivateKey, Ed448PublicKey};
use super::scheme::{PK_LEN, SIG_LEN, SK_LEN};

/// The Ed448 self-test status. Only [`self_test`] runs it, so only the Ed448 KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::Ed448);

/// The signature of a message under a private key and a context.
#[derive(Clone, Copy)]
struct SigGenKat {
    d: [u8; SK_LEN],
    ctx: [u8; 8],
    msg: [u8; 128],
    sig: [u8; SIG_LEN],
}

/// A public key, a message and a signature, under the empty context, for the verifier: one it
/// accepts, or one it rejects.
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

/// The Ed448 known answers.
const KAT: Kat = Kat { siggen: SIGGEN, sigver: SIGVER, sigver_reject: SIGVER_REJECT };

/// ACVP `EDDSA-SigGen-1.0`, `tgId` 3 (ED-448, not pre-hash), `tcId` 25: the group's `d`, and
/// the case's `context`, `message`, `signature`.
const SIGGEN: SigGenKat = SigGenKat {
    d: [
        0xe9, 0xc5, 0xe1, 0x2c, 0xb1, 0x6f, 0x99, 0xf0, //
        0xa6, 0x6e, 0x41, 0xd9, 0xe5, 0xa9, 0xaf, 0x21, //
        0xd2, 0x78, 0x0d, 0x0f, 0x63, 0xb2, 0x0e, 0xb0, //
        0x2e, 0x11, 0x7f, 0x13, 0xe5, 0x1c, 0x4a, 0x94, //
        0x69, 0x64, 0xbb, 0x3c, 0x82, 0x63, 0xe9, 0x6b, //
        0xc7, 0x55, 0x53, 0xfe, 0x38, 0x4b, 0x12, 0xf2, //
        0x81, 0xe9, 0x9b, 0xf5, 0xdd, 0x9a, 0x65, 0xa4, //
        0x03,
    ],
    ctx: [0x40, 0x37, 0x53, 0x76, 0x05, 0x21, 0xbb, 0xf2],
    msg: [
        0x54, 0x51, 0x69, 0x90, 0x74, 0xd9, 0x13, 0xf6, //
        0x37, 0x4b, 0xfd, 0x72, 0x72, 0x2c, 0x5e, 0x22, //
        0x9a, 0xf6, 0x77, 0xc8, 0xbf, 0x36, 0x91, 0x46, //
        0x21, 0x34, 0x6d, 0x4e, 0xac, 0x14, 0x60, 0x41, //
        0xe2, 0x84, 0x62, 0x96, 0x5c, 0x43, 0x84, 0x31, //
        0x96, 0xf2, 0x1d, 0x68, 0xcc, 0x77, 0xe2, 0xae, //
        0x86, 0x00, 0x8b, 0x66, 0x62, 0x9d, 0x76, 0xb6, //
        0xe8, 0xc6, 0xd3, 0xf9, 0x0a, 0xaa, 0xe8, 0x54, //
        0xb3, 0xca, 0xe9, 0x54, 0xda, 0xe4, 0x23, 0x25, //
        0x5c, 0xda, 0x66, 0x35, 0xed, 0x79, 0x0c, 0xf5, //
        0x2d, 0x78, 0xf8, 0x95, 0x69, 0x13, 0x0b, 0xcc, //
        0xd9, 0x3c, 0x7a, 0x80, 0x69, 0xe0, 0x0b, 0xfd, //
        0x27, 0x0a, 0xe2, 0xd9, 0x6d, 0x10, 0x26, 0x7f, //
        0x96, 0xf4, 0x7a, 0x6d, 0x69, 0x4f, 0xf3, 0x63, //
        0x46, 0x3d, 0xd9, 0x15, 0xa7, 0x10, 0x5f, 0x95, //
        0xa3, 0x57, 0x65, 0x01, 0x63, 0xb9, 0x1a, 0xd6,
    ],
    sig: [
        0x9b, 0xe1, 0x90, 0x50, 0xc8, 0xea, 0x50, 0x09, //
        0x79, 0xa6, 0x75, 0x69, 0x52, 0xb2, 0xfc, 0xc9, //
        0x80, 0x36, 0xf1, 0x07, 0x5a, 0x74, 0x77, 0x12, //
        0x85, 0xea, 0x68, 0x0e, 0x90, 0xdf, 0x29, 0x27, //
        0xcd, 0xc7, 0xa7, 0x7d, 0x9f, 0x50, 0xe2, 0x1e, //
        0x14, 0x71, 0x82, 0x4a, 0x97, 0xd4, 0xe6, 0x87, //
        0xbe, 0xfd, 0x82, 0xba, 0x91, 0xc1, 0x3d, 0xe9, //
        0x00, 0x12, 0xc4, 0x06, 0x0d, 0xed, 0x5b, 0xb0, //
        0x03, 0x89, 0xfd, 0x48, 0x0c, 0xb2, 0xe4, 0xa0, //
        0x0c, 0x31, 0x87, 0xe8, 0xff, 0xc9, 0xd4, 0x2b, //
        0xca, 0x10, 0xd0, 0x08, 0xaa, 0xb6, 0x8e, 0xdc, //
        0xa3, 0x94, 0x87, 0x99, 0x77, 0xb7, 0xec, 0xf3, //
        0xff, 0x91, 0x35, 0x75, 0x43, 0x5e, 0xf7, 0x33, //
        0x11, 0xd0, 0xae, 0xb6, 0xc7, 0x25, 0xb3, 0x5b, //
        0x17, 0x00,
    ],
};

/// ACVP `EDDSA-SigVer-1.0`, `tgId` 3 (ED-448, not pre-hash), `tcId` 14 (`testPassed: true`): `q`,
/// `message`, `signature`.
const SIGVER: SigVerKat = SigVerKat {
    q: [
        0xbb, 0x7e, 0xa6, 0x66, 0xfa, 0x9a, 0x7d, 0xf1, //
        0xfb, 0x16, 0xf6, 0x61, 0xfa, 0xdd, 0x43, 0x76, //
        0x71, 0x4f, 0xd8, 0xc0, 0x1d, 0x97, 0x81, 0x19, //
        0xd7, 0x7f, 0x6b, 0xce, 0xba, 0xd5, 0xa4, 0x55, //
        0x5c, 0x1c, 0xfe, 0x8d, 0x7b, 0xa4, 0x43, 0xbb, //
        0x30, 0xad, 0xae, 0x97, 0x9d, 0x0d, 0xff, 0x9a, //
        0x76, 0xbf, 0x11, 0x6c, 0x21, 0x32, 0x5c, 0x72, //
        0x80,
    ],
    msg: [
        0xf6, 0x1a, 0x83, 0x43, 0xa3, 0x2f, 0x9b, 0xed, //
        0xe1, 0x2a, 0xa3, 0x55, 0x3b, 0x08, 0x05, 0x0b, //
        0x8c, 0x83, 0xba, 0x75, 0x28, 0xd6, 0x69, 0x6b, //
        0x39, 0xef, 0xc1, 0xf6, 0x5d, 0x2f, 0x17, 0x9d, //
        0xb5, 0x8d, 0x57, 0x06, 0xf3, 0xb2, 0x0e, 0xef, //
        0x9c, 0x07, 0x13, 0x41, 0x28, 0x3b, 0x5e, 0x05, //
        0x16, 0x6e, 0x00, 0xcf, 0xae, 0xd4, 0x8b, 0x4d, //
        0x21, 0x76, 0xf6, 0xb2, 0x1e, 0x37, 0xf5, 0xf4, //
        0x6c, 0xcc, 0x90, 0x99, 0x0d, 0x1b, 0x7a, 0x8c, //
        0x53, 0x68, 0x4a, 0xb3, 0x24, 0x8b, 0xe2, 0x2f, //
        0xa2, 0xe0, 0x2d, 0x52, 0x23, 0x84, 0x69, 0x46, //
        0x26, 0x64, 0x22, 0x6d, 0x3f, 0x61, 0x58, 0xe6, //
        0xbb, 0x37, 0xcc, 0x0b, 0x6a, 0x00, 0xe5, 0x43, //
        0xc1, 0x24, 0x53, 0x17, 0x1b, 0xb2, 0xb2, 0x43, //
        0xe4, 0x35, 0x14, 0x76, 0x1d, 0xb0, 0x2b, 0x39, //
        0xd7, 0xfb, 0x99, 0xf2, 0x5e, 0x3b, 0xb1, 0xa6,
    ],
    sig: [
        0x98, 0x35, 0x5b, 0x77, 0xd2, 0xf5, 0xca, 0x16, //
        0xfe, 0x31, 0x70, 0x74, 0x55, 0x51, 0x89, 0x7d, //
        0xa0, 0xfd, 0xc7, 0x9f, 0xba, 0x19, 0xd6, 0x17, //
        0xe2, 0xe8, 0x8a, 0x96, 0x23, 0x43, 0xcd, 0x5b, //
        0x8e, 0x0d, 0x3d, 0xcd, 0xa6, 0x3b, 0xd2, 0x8e, //
        0xc9, 0xc9, 0xbe, 0xcd, 0x7d, 0xf6, 0x69, 0xdb, //
        0x07, 0x22, 0x9a, 0x03, 0x88, 0x89, 0x1a, 0x69, //
        0x00, 0xf5, 0xe1, 0x30, 0x0e, 0x9e, 0xeb, 0xda, //
        0x3b, 0x58, 0x3e, 0xea, 0x9f, 0xd9, 0x2f, 0x60, //
        0x4f, 0x43, 0x68, 0xce, 0xdd, 0x51, 0xdb, 0x30, //
        0x71, 0x1f, 0xe2, 0xe4, 0x6e, 0xa4, 0x57, 0xfc, //
        0x70, 0x7b, 0xdd, 0x58, 0x2c, 0xec, 0xbe, 0x98, //
        0x4d, 0x3b, 0xe0, 0x71, 0xda, 0xa4, 0xc9, 0x1f, //
        0xe8, 0xde, 0x5c, 0xe4, 0xac, 0x13, 0x79, 0xe2, //
        0x3a, 0x00,
    ],
};

/// ACVP `EDDSA-SigVer-1.0`, `tgId` 3 (ED-448, not pre-hash), `tcId` 12 (`testPassed: false`,
/// `"reason": "modify message"`): `q`, `message`, `signature`. The key and `R` decode and `S` is
/// below the group order, so it is the verification equation that rejects the signature; in the
/// group's "modify s" case `S` is out of range, and the equation is never reached.
const SIGVER_REJECT: SigVerKat = SigVerKat {
    q: [
        0x20, 0xf5, 0xeb, 0xfa, 0x70, 0xb7, 0x73, 0xda, //
        0x21, 0xb3, 0x7f, 0xaa, 0xde, 0x2a, 0x6b, 0x98, //
        0x74, 0xef, 0xeb, 0x47, 0x01, 0x74, 0x62, 0x49, //
        0xef, 0xb1, 0xbb, 0x12, 0x27, 0x59, 0xd0, 0x8e, //
        0xcc, 0x70, 0x06, 0x9b, 0xf1, 0xc9, 0xfd, 0x8a, //
        0xa5, 0x16, 0x98, 0x09, 0x0a, 0x77, 0xaf, 0x55, //
        0x58, 0x81, 0x03, 0xd4, 0xfe, 0xaf, 0x72, 0xf3, //
        0x80,
    ],
    msg: [
        0x98, 0xe1, 0xac, 0x33, 0x8d, 0x9b, 0x68, 0x26, //
        0x9e, 0x1c, 0x2c, 0xf3, 0x04, 0xfe, 0x4f, 0xb5, //
        0x1b, 0xac, 0x4b, 0xfe, 0xbd, 0x1e, 0xe8, 0xc8, //
        0xf3, 0xca, 0xa2, 0x15, 0xe1, 0x42, 0x3d, 0xff, //
        0x68, 0xbb, 0x57, 0x89, 0x41, 0xde, 0x21, 0x9b, //
        0x56, 0x86, 0xd4, 0xca, 0xc9, 0x88, 0x5b, 0x29, //
        0xe4, 0xee, 0x62, 0xd1, 0x82, 0xba, 0x86, 0xf0, //
        0x6b, 0xee, 0x11, 0xae, 0x37, 0xbf, 0xac, 0x72, //
        0xe6, 0xf5, 0x7b, 0x60, 0x27, 0x34, 0xa4, 0x7d, //
        0x7e, 0xcd, 0xb9, 0x43, 0x0e, 0x54, 0xb6, 0x05, //
        0x79, 0xda, 0xd4, 0x8e, 0xb5, 0x23, 0xf5, 0xe3, //
        0x1c, 0x7f, 0xbe, 0xe5, 0x5b, 0x9f, 0x69, 0x10, //
        0xca, 0xe3, 0x1e, 0x7f, 0x8d, 0xd5, 0x03, 0xb9, //
        0x7d, 0x17, 0xf5, 0x77, 0x9e, 0xa2, 0x6f, 0x29, //
        0xd4, 0x6d, 0x4d, 0xa0, 0xd0, 0x77, 0x55, 0x05, //
        0x75, 0x09, 0x35, 0x2a, 0xee, 0x21, 0x94, 0x73,
    ],
    sig: [
        0x6d, 0x6e, 0x4b, 0x84, 0x2f, 0x19, 0x9d, 0x35, //
        0x23, 0x90, 0xef, 0xdf, 0xac, 0xcb, 0x47, 0xd4, //
        0x0c, 0x1b, 0x19, 0xc9, 0x7c, 0xf2, 0x96, 0x81, //
        0x3f, 0x4d, 0xf5, 0x52, 0x79, 0x25, 0x1f, 0x54, //
        0xb4, 0x37, 0xca, 0xa8, 0x00, 0x4c, 0x2a, 0x9e, //
        0x52, 0xbc, 0x3d, 0xc4, 0xc4, 0xed, 0x90, 0x72, //
        0xbc, 0xc6, 0x16, 0xa2, 0x3b, 0xdc, 0x29, 0x2c, //
        0x80, 0xb9, 0x8b, 0x5c, 0x27, 0x2b, 0x75, 0x6c, //
        0xc1, 0x19, 0x87, 0xa6, 0xf8, 0x96, 0xf9, 0xf3, //
        0x24, 0x03, 0xc4, 0x23, 0xad, 0x75, 0xe2, 0x95, //
        0xe7, 0x58, 0x36, 0xe7, 0x8c, 0x35, 0x8e, 0x35, //
        0x61, 0xdc, 0xde, 0x17, 0xc2, 0xb8, 0xe9, 0xf3, //
        0x36, 0x1c, 0x9f, 0x4f, 0x8e, 0x71, 0xa3, 0xfa, //
        0x75, 0xc1, 0x27, 0xba, 0x45, 0x5a, 0x41, 0x8c, //
        0x09, 0x00,
    ],
};

/// The message the pair-wise consistency test signs; any message would do.
// `dev_scripts/ecdsa_stack_harness/src/ed.rs` has a copy, which changes with it.
const PCT_MESSAGE: &[u8] = b"bouncycastle-ec Ed448 pair-wise consistency test";

/// The answers [`self_test`] runs against: [`KAT`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="ed448"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where the answer of each of
/// the three checks is wrong: one bit of the signature to generate, one bit of the message of the
/// signature to accept, and, as the signature to reject, the one that verifies. The self-test
/// then fails as it would on a fault in the implementation, and each check fails by itself (the
/// unit test `every_check_fails_on_the_corrupted_answers`).
#[cfg(not(bouncycastle_fips_corrupt_kat = "ed448"))]
const SELF_TEST_KAT: Kat = KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "ed448")]
const SELF_TEST_KAT: Kat = {
    let mut kat = KAT;
    kat.siggen.sig[0] ^= 0x01;
    kat.sigver.msg[0] ^= 0x01;
    kat.sigver_reject = KAT.sigver;
    kat
};

/// Runs the Ed448 self-test: signature generation and verification, each against a compiled-in
/// known answer, and the verification of a compiled-in signature that must be rejected, after the
/// SHA-3 self-test if that has not passed. It covers Ed448ph too. If it has not run when
/// Ed448 is first used, that use runs it. It may be run again at any time; once it has passed,
/// Ed448 stays available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-3 self-test's error, naming that algorithm, if it had not passed and fails now.
///   The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if a signature differs or does not verify, or the
///   one that must be rejected is accepted. The module is then in the error state, and every
///   self-tested algorithm in [`SelfTestStatus::Failed`], until the program restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the Ed448 self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_ec::ed448::{self_test, self_test_status};
///
/// self_test().expect("the Ed448 self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The KAT's hashes go through their own gate, which would run their self-test on first use
    // too, but panic inside this KAT if it failed. Run first, a failure is an error naming its
    // algorithm. In the error state the cell refuses by itself, naming Ed448.
    if error_state().is_none() && sha3::self_test_status() != SelfTestStatus::Passed {
        sha3::self_test()?;
    }
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed.
    #[cfg(bouncycastle_fips_integrity)]
    if error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&SELF_TEST_KAT)))
}

/// Where the Ed448 self-test stands. Ed448 and Ed448ph can be used only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only Ed448.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate of every Ed448 and Ed448ph service (key generation, the decoding of a private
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
/// state, naming Ed448, and the pair must not be used.
pub(super) fn pairwise_consistency_test(
    sk: &Ed448PrivateKey,
    pk: &Ed448PublicKey,
) -> Result<(), SignatureError> {
    if signs_and_verifies(sk, pk) {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::Ed448);
        Err(SignatureError::ConsistencyCheckFailed)
    }
}

/// What the stack wipe overwrites, in 64-bit words, after the pair-wise consistency test: 15360
/// bytes. Unwiped, key generation with the test writes to at most 11976 bytes below its call
/// under rustc 1.88 and 11720 under 1.100 and 1.101, and the least wipe that leaves nothing is
/// 10688 bytes under 1.88 and at most 10624 under the other two (x86-64,
/// `dev_scripts/ecdsa_stack_harness` with its `fips` feature and the wipe's margin at 0; arm64
/// is still to be measured).
const PCT_STACK_WORDS: usize = 1920;

/// Whether a signature of [`PCT_MESSAGE`] under `sk` is made and verifies under `pk`. All of it
/// in a frame whose stack is overwritten afterwards: the signature is made from the private key
/// and goes to no one, so neither it nor what verification computes from it is left behind.
fn signs_and_verifies(sk: &Ed448PrivateKey, pk: &Ed448PublicKey) -> bool {
    in_wiped_frame_scaled::<u64, 0, PCT_STACK_WORDS, _>(|| {
        let mut sig = [0u8; SIG_LEN];
        sk.sign_ungated(PCT_MESSAGE, b"", &mut sig).is_ok()
            && pk.verify_ungated(PCT_MESSAGE, b"", &sig).is_ok()
    })
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    siggen_matches(&kat.siggen) && sigver_accepts(&kat.sigver) && sigver_rejects(&kat.sigver_reject)
}

/// FIPS 186-5 Section 7.6: the signature of `kat.msg` under `kat.d` and `kat.ctx` is `kat.sig`.
fn siggen_matches(kat: &SigGenKat) -> bool {
    let mut sk = Ed448PrivateKey::zeroized();
    let mut sig = [0u8; SIG_LEN];
    Ed448PrivateKey::fill_from_bytes(&kat.d, &mut sk).is_ok()
        && sk.sign_ungated(&kat.msg, &kat.ctx, &mut sig).is_ok()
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
    let pk = Ed448PublicKey::from_bytes(&kat.q).ok()?;
    Some(pk.verify_ungated(&kat.msg, b"", &kat.sig))
}

// None of these tests fails STATUS or enters the module error state, which are process-global and
// shared with every other unit test of the crate, except in a child process: a failed pair-wise
// consistency test enters the error state, and only the crate can hand key generation's last
// step a pair that does not belong together, so the last test re-runs this test binary for the
// `#[ignore]`d one after it. The status, the gates and the error state are otherwise tested by the
// `ed448_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::keys::{accept_generated, keygen, keygen_tested};
    use super::*;
    use bouncycastle_rng::HashDRBG_SHA512;
    use std::string::String;

    fn decoded(d: &[u8; SK_LEN]) -> Ed448PrivateKey {
        let mut sk = Ed448PrivateKey::zeroized();
        Ed448PrivateKey::fill_from_bytes(d, &mut sk).unwrap();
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
        for i in 0..SK_LEN + 8 + 128 + SIG_LEN {
            let mut bad = KAT;
            let kat = &mut bad.siggen;
            flip(&mut [&mut kat.d, &mut kat.ctx, &mut kat.msg, &mut kat.sig], i);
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
    #[cfg(bouncycastle_fips_corrupt_kat = "ed448")]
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
        assert!(!signs_and_verifies(&Ed448PrivateKey::zeroized(), &pk), "signs nothing");
    }

    // Key generation hands back the public key its consistency test checked. Its gate runs the
    // self-test, which moves STATUS only to `Passed`, where no other test of this binary is
    // affected.
    #[test]
    fn key_generation_runs_the_pct() {
        let mut rng = HashDRBG_SHA512::new_from_os();
        let mut sk = Ed448PrivateKey::zeroized();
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
                "ed::ed448::self_test::tests::child_a_failed_pct_enters_the_error_state",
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
        assert!(other == Ed448PrivateKey::zeroized(), "the refused key is zeroized");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::Ed448));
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
