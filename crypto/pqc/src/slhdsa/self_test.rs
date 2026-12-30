//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for SLH-DSA, the status that gates the
//! module's SLH-DSA services on it, and the pair-wise consistency test on every key pair they
//! generate. Only compiled with the `fips` cargo feature.
//!
//! The requirements are quoted in the `bouncycastle-fips` crate docs ("Requirements"); this
//! module implements the SLH-DSA ones and nothing else. FIPS 140-3 IG 10.3.A Resolution 16 asks
//! for a CAST of key generation, of signature generation and of signature verification, each
//! through FIPS 205's external or internal algorithm; the internal ones are used here
//! (Algorithms 18, 19 and 20), on one SHA2 and one SHAKE parameter set (Note29), the smallest
//! (Note30): SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f, whose 𝑛 is the smallest and whose XMSS
//! trees are the lowest of FIPS 205, Table 2 (ℎ′ = 3). The pure CASTs cover HashSLH-DSA (Notes 27
//! and 28), which signs and verifies through the same internal functions.
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from the NIST ACVP sample vector
//! sets for SLH-DSA (`revision = FIPS205`, `isSample = true`) as bc-test-data holds them, at its
//! commit `f2485428`, under `pqc/crypto/slhdsa/`, which give FIPS 205's internal interface:
//!
//! * `SLH-DSA-keyGen.txt`, `vsId` 2622840 (SLH-DSA-SHA2-128f), `tgId` 1, `tcId` 1, and `vsId`
//!   2622846 (SLH-DSA-SHAKE-128f), `tgId` 1, `tcId` 1: `skSeed`, `skPrf`, `pkSeed` and `sk`;
//! * `SLH-DSA-sigGen.txt`, `vsId` 2622824 (SLH-DSA-SHA2-128f), `tgId` 1 (`deterministic =
//!   true`), `tcId` 6, and `vsId` 2622830 (SLH-DSA-SHAKE-128f), `tgId` 1 (`deterministic =
//!   true`), `tcId` 7: `sk`, the one-byte `message`, and the SHA-256 of the 17,088-byte
//!   `signature`.
//!
//! The signature is compared by its SHA-256, which GeneralNote7 of IG 10.3.A permits of an
//! approved hash that has been self-tested first: [`self_test`] runs the SHA-256 self-test
//! first. The verification CAST then verifies the signature the generation CAST has just shown
//! to be the known one, under the public key in `sk`, and checks that the same signature with
//! one bit changed is rejected, which Resolution 16 does not ask for: a verifier that accepted
//! everything would otherwise pass. The unit tests check every constant against the two files.
//!
//! # How the KAT reaches SLH-DSA before it is available
//!
//! It calls the three functions every key generation, signature and verification of the module
//! goes through (`keygen_in_place`, `slh_sign_internal`, `slh_verify_internal`), which are
//! below the gates. Those hash with SHA-256, HMAC-SHA-256 and SHAKE256 from
//! `bouncycastle-digest`, through that crate's public, gated types, which this crate cannot
//! bypass; so [`self_test`] runs the SHA-256, SHA-512, HMAC and SHA-3 self-tests first if they
//! have not passed (SHA-512 for the 192- and 256-bit SHA2 sets, which the KAT does not run), and
//! reports a failure of any as that algorithm's. If another thread puts the module in the error
//! state while the KAT runs, the KAT's next hash panics; the status is `Failed` either way.
//!
//! # The pair-wise consistency test
//!
//! IG 10.3.A Additional Comment 1 allows the test on a FIPS 205 pair to be the confirmation that
//! the public and the private key share PK.seed. [`pairwise_consistency_test`] compares the
//! public key key generation hands back with the PK.seed and PK.root in the private key, before
//! key generation returns the pair.

#![allow(non_snake_case)]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    error_state, opaque,
};
use bouncycastle_core::traits::{Hash, PrivateKey};
use bouncycastle_digest::sha2::{
    SHA256, sha256_self_test, sha256_self_test_status, sha512_self_test, sha512_self_test_status,
};

use crate::slhdsa::params::{
    PrivateKeyLen, SLHDSA_SHA2_128fParams, SLHDSA_SHAKE_128fParams, SLHDSAParams, SignatureLen,
};
use crate::slhdsa::slhdsa::{keygen_in_place, slh_sign_internal, slh_verify_internal};
use crate::slhdsa::slhdsa_keys::{SLHDSAPrivateKey, SLHDSAPublicKey};

/// The SLH-DSA self-test status. Only [`self_test`] runs it, so only the SLH-DSA KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::SLHDSA);

/// 𝑛 of the two parameter sets the KAT runs.
const N: usize = 16;
/// Their private key length, 4𝑛.
const SK_LEN: usize = 4 * N;
/// Their signature length (FIPS 205, Table 2).
const SIG_LEN: usize = 17_088;

/// The known answers of one parameter set.
#[derive(Clone, Copy)]
struct SetKat {
    /// Key generation: SK.seed.
    sk_seed: [u8; N],
    /// Key generation: SK.prf.
    sk_prf: [u8; N],
    /// Key generation: PK.seed.
    pk_seed: [u8; N],
    /// Key generation: the private key of those three seeds.
    keygen_sk: [u8; SK_LEN],
    /// Signing and verifying: the private key.
    sk: [u8; SK_LEN],
    /// Signing and verifying: the message, 𝑀 of Algorithms 19 and 20.
    msg: [u8; 1],
    /// Signing: SHA-256 of the deterministic signature of `msg` under `sk`.
    sig_sha256: [u8; 32],
}

/// The known answers: a SHA2 and a SHAKE parameter set.
#[derive(Clone, Copy)]
struct Kat {
    sha2: SetKat,
    shake: SetKat,
}

/// The SLH-DSA known answers.
const KAT: Kat = Kat { sha2: SHA2_128F, shake: SHAKE_128F };

/// SLH-DSA-SHA2-128f. ACVP `SLH-DSA-keyGen.txt`, `vsId` 2622840, `tgId` 1, `tcId` 1: `skSeed`,
/// `skPrf`, `pkSeed`, `sk`. ACVP `SLH-DSA-sigGen.txt`, `vsId` 2622824, `tgId` 1, `tcId` 6: `sk`,
/// `message`, and the SHA-256 of `signature`.
const SHA2_128F: SetKat = SetKat {
    sk_seed: [
        0xda, 0x36, 0xdb, 0x99, 0x34, 0x71, 0xa4, 0x88, //
        0xce, 0x8f, 0x77, 0x00, 0xf2, 0x1f, 0xfa, 0xc5,
    ],
    sk_prf: [
        0x61, 0xb4, 0x48, 0x34, 0x27, 0x55, 0xe9, 0x03, //
        0xac, 0x30, 0x2e, 0x71, 0x44, 0xff, 0xef, 0xcb,
    ],
    pk_seed: [
        0x55, 0xd3, 0xab, 0x2d, 0x17, 0x91, 0x62, 0xf8, //
        0xbe, 0xf2, 0x5a, 0x09, 0x89, 0x74, 0x08, 0x6f,
    ],
    keygen_sk: [
        0xda, 0x36, 0xdb, 0x99, 0x34, 0x71, 0xa4, 0x88, //
        0xce, 0x8f, 0x77, 0x00, 0xf2, 0x1f, 0xfa, 0xc5, //
        0x61, 0xb4, 0x48, 0x34, 0x27, 0x55, 0xe9, 0x03, //
        0xac, 0x30, 0x2e, 0x71, 0x44, 0xff, 0xef, 0xcb, //
        0x55, 0xd3, 0xab, 0x2d, 0x17, 0x91, 0x62, 0xf8, //
        0xbe, 0xf2, 0x5a, 0x09, 0x89, 0x74, 0x08, 0x6f, //
        0xff, 0x4e, 0xdf, 0x2f, 0x49, 0xc6, 0x69, 0x17, //
        0x42, 0x4d, 0x24, 0x75, 0x2d, 0xb1, 0x2e, 0x23,
    ],
    sk: [
        0x90, 0x67, 0x74, 0x87, 0x31, 0xca, 0xff, 0x7c, //
        0x76, 0x9b, 0x93, 0x56, 0xbb, 0x4d, 0x2c, 0xcc, //
        0xae, 0xf6, 0x42, 0x9b, 0xb4, 0x51, 0x76, 0x74, //
        0x61, 0x1f, 0x9b, 0x80, 0x20, 0xc6, 0x77, 0x8d, //
        0x80, 0x8f, 0x56, 0x5a, 0x8d, 0xec, 0xb9, 0xbe, //
        0xda, 0xb6, 0xf3, 0x24, 0x8e, 0x9c, 0x93, 0xa2, //
        0x1d, 0x4e, 0x6f, 0x9a, 0x8c, 0xf7, 0xc2, 0x03, //
        0xa6, 0xa9, 0xec, 0xfb, 0x43, 0x1e, 0x35, 0xc9,
    ],
    msg: [0x10],
    sig_sha256: [
        0x12, 0xc0, 0x45, 0xd6, 0x7b, 0xf9, 0xdc, 0x56, //
        0x7e, 0xe6, 0xf0, 0x54, 0x2b, 0x3e, 0xc3, 0x6f, //
        0x89, 0xff, 0x41, 0xef, 0xf8, 0xc8, 0x83, 0xa2, //
        0xf4, 0x2a, 0xcf, 0x4d, 0x87, 0x55, 0x9a, 0x48,
    ],
};

/// SLH-DSA-SHAKE-128f. ACVP `SLH-DSA-keyGen.txt`, `vsId` 2622846, `tgId` 1, `tcId` 1: `skSeed`,
/// `skPrf`, `pkSeed`, `sk`. ACVP `SLH-DSA-sigGen.txt`, `vsId` 2622830, `tgId` 1, `tcId` 7: `sk`,
/// `message`, and the SHA-256 of `signature`.
const SHAKE_128F: SetKat = SetKat {
    sk_seed: [
        0x76, 0xce, 0xfa, 0x46, 0x09, 0x0e, 0x5f, 0xe3, //
        0xdd, 0x6b, 0xe7, 0xaa, 0xf3, 0x90, 0x70, 0xd4,
    ],
    sk_prf: [
        0x1c, 0xfa, 0x83, 0x04, 0xb7, 0x90, 0xa7, 0x0f, //
        0x0b, 0x5a, 0x36, 0xe2, 0x6a, 0x9f, 0xd2, 0x99,
    ],
    pk_seed: [
        0xdc, 0xe5, 0x13, 0x1e, 0xf8, 0x5b, 0x53, 0x1a, //
        0x0f, 0xb8, 0x32, 0x73, 0x89, 0x3e, 0x2d, 0xaa,
    ],
    keygen_sk: [
        0x76, 0xce, 0xfa, 0x46, 0x09, 0x0e, 0x5f, 0xe3, //
        0xdd, 0x6b, 0xe7, 0xaa, 0xf3, 0x90, 0x70, 0xd4, //
        0x1c, 0xfa, 0x83, 0x04, 0xb7, 0x90, 0xa7, 0x0f, //
        0x0b, 0x5a, 0x36, 0xe2, 0x6a, 0x9f, 0xd2, 0x99, //
        0xdc, 0xe5, 0x13, 0x1e, 0xf8, 0x5b, 0x53, 0x1a, //
        0x0f, 0xb8, 0x32, 0x73, 0x89, 0x3e, 0x2d, 0xaa, //
        0xfa, 0x26, 0x99, 0xf5, 0x6e, 0xa5, 0xb4, 0x4e, //
        0x49, 0x5f, 0x81, 0xdf, 0xc8, 0x25, 0x17, 0x6f,
    ],
    sk: [
        0x61, 0x1d, 0xb3, 0x26, 0xdf, 0xfe, 0x49, 0x02, //
        0x7a, 0x6c, 0x1c, 0x7a, 0xe8, 0xc7, 0x36, 0x5c, //
        0xcc, 0x0e, 0x88, 0x55, 0xae, 0x33, 0x48, 0x39, //
        0x24, 0x8a, 0xfc, 0xef, 0x4e, 0x7c, 0x5f, 0x67, //
        0x51, 0x77, 0xcd, 0x73, 0x56, 0x07, 0x6d, 0x98, //
        0xe8, 0xa6, 0x9b, 0xbe, 0x3d, 0x0d, 0xe5, 0x97, //
        0xa0, 0x4b, 0x8d, 0x31, 0x70, 0x62, 0x2e, 0xd7, //
        0xb1, 0xe0, 0xca, 0x28, 0x30, 0x2d, 0x07, 0x2a,
    ],
    msg: [0xd7],
    sig_sha256: [
        0x94, 0xfe, 0x55, 0xa1, 0x99, 0xa3, 0x3c, 0xf1, //
        0x2e, 0xc1, 0xc4, 0x26, 0xe4, 0x45, 0x34, 0xab, //
        0xa4, 0x3a, 0x01, 0x0f, 0xee, 0x15, 0x7d, 0xf5, //
        0x2c, 0x1b, 0xb3, 0x50, 0x35, 0xa6, 0x89, 0x9a,
    ],
};

/// The answers [`self_test`] runs against: [`KAT`], except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="slhdsa"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the SHA-256
/// of the SLH-DSA-SHA2-128f signature is wrong, so that the self-test fails as it would on a
/// fault in the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "slhdsa"))]
const SELF_TEST_KAT: Kat = KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "slhdsa")]
const SELF_TEST_KAT: Kat = {
    let mut kat = KAT;
    kat.sha2.sig_sha256[0] ^= 0x01;
    kat
};

/// Runs the SLH-DSA self-test: key generation, deterministic signature generation and signature
/// verification on SLH-DSA-SHA2-128f and on SLH-DSA-SHAKE-128f, each against a compiled-in known
/// answer, and the verification of a changed signature that must be rejected, after the SHA-256,
/// SHA-512, HMAC and SHA-3 self-tests if those have not passed. If it has not run when SLH-DSA is
/// first used in the module, that use runs it. It may be run again at any time; once it has
/// passed, SLH-DSA stays available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-256, SHA-512, HMAC or SHA-3 self-test's error, naming that algorithm, if it had
///   not passed and fails now. The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if a key or a signature differs, a signature does
///   not verify, or the one that must be rejected is accepted. The module is then in the error
///   state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the SLH-DSA self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs; see the module docs.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_pqc::slhdsa::{self_test, self_test_status};
///
/// self_test().expect("the SLH-DSA self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The KAT's hashes and HMAC go through their own gates, which would run their self-tests on
    // first use too, but panic inside this KAT if one failed. Run first, a failure is an error
    // naming its algorithm. In the error state the cell refuses by itself, naming SLH-DSA.
    if error_state().is_none() {
        if sha256_self_test_status() != SelfTestStatus::Passed {
            sha256_self_test()?;
        }
        if sha512_self_test_status() != SelfTestStatus::Passed {
            sha512_self_test()?;
        }
        if bouncycastle_digest::hmac::self_test_status() != SelfTestStatus::Passed {
            bouncycastle_digest::hmac::self_test()?;
        }
        if bouncycastle_digest::sha3::self_test_status() != SelfTestStatus::Passed {
            bouncycastle_digest::sha3::self_test()?;
        }
    }
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&SELF_TEST_KAT)))
}

/// Where the SLH-DSA self-test stands. SLH-DSA in the module can be used only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only SLH-DSA.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate of every SLH-DSA and HashSLH-DSA service of the module (key generation, the key-pair
/// check, signing and verifying, and the making of a signer or verifier), on every parameter set
/// and whatever the pre-hash. It admits only in `Passed`. On first use (`NotRun`) it runs the
/// self-test itself, and while another thread's first run is in progress (`Running`) it waits for
/// that run; either way it then admits or refuses on the result. `Failed`, and the module error
/// state, refuse without running anything. The KAT does not come through here, so the run this
/// starts never re-enters it.
pub(in crate::slhdsa) fn require_passed() -> Result<(), SignatureError> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => {
            bouncycastle_digest::integrity::module_gate().map_err(SignatureError::SelfTestNotPassed)
        }
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => bouncycastle_digest::integrity::module_gate()
                .map_err(SignatureError::SelfTestNotPassed),
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => Err(SignatureError::SelfTestNotPassed(e.status())),
        },
        SelfTestStatus::Failed => Err(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed)),
    }
}

/// [`require_passed`] for a function that returns no `Result`.
///
/// # Panics
/// If the gate refuses, saying why.
pub(in crate::slhdsa) fn assert_passed() {
    if let Err(e) = require_passed() {
        refuse(e)
    }
}

/// The panic of [`assert_passed`]: the module-wide gate's, which names the error state, a failed
/// software integrity test or a validated build's missing start-up call, or else the refusal.
#[cold]
#[inline(never)]
fn refuse(refusal: SignatureError) -> ! {
    bouncycastle_digest::integrity::require_module_gate(SERVICE);
    panic!("{SERVICE} cannot be used: its FIPS 140-3 self-test has not passed ({refusal:?})")
}

/// The name of the service in a panic.
const SERVICE: &str = "SLH-DSA";

/// The check a signer or verifier makes before it takes data or produces a result, so that one
/// that exists when the module enters the error state stops.
///
/// # Panics
/// In the error state: `do_update` returns no `Result`, and the finals refuse the same way so
/// that a worker stops at whichever call comes next.
#[inline(always)]
pub(in crate::slhdsa) fn assert_operational() {
    bouncycastle_core::fips::assert_operational(SelfTestedAlgorithm::SLHDSA);
}

/// The gate a private key passes before it is written out: the module-wide one, and not the
/// SLH-DSA self-test, which decoding the key did not wait for either. A plaintext private key is
/// data output (AS03.07, quoted in the `bouncycastle-fips` crate docs).
///
/// # Panics
/// If the gate refuses.
#[inline(always)]
pub(in crate::slhdsa) fn assert_encodable() {
    bouncycastle_digest::integrity::require_module_gate(SERVICE);
}

/// The pair-wise consistency test on a key pair key generation has just made: `Ok` if the public
/// key it hands back is the PK.seed and PK.root of the private key. Otherwise the module enters
/// the error state, naming SLH-DSA, and the pair must not be used.
pub(in crate::slhdsa) fn pairwise_consistency_test<P: SLHDSAParams>(
    pk: &SLHDSAPublicKey<P>,
    sk: &SLHDSAPrivateKey<P>,
) -> Result<(), SignatureError> {
    #[cfg(test)]
    tests::PCT_RUNS.with(|runs| runs.set(runs.get() + 1));
    if *pk == sk.pk {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::SLHDSA);
        Err(SignatureError::ConsistencyCheckFailed)
    }
}

/// Key generation's last step: the pair-wise consistency test on the pair it made. On a failure
/// both keys are zeroized, so that the pair is never the caller's.
pub(in crate::slhdsa) fn accept_generated<P: SLHDSAParams>(
    pk: &mut SLHDSAPublicKey<P>,
    sk: &mut SLHDSAPrivateKey<P>,
) -> Result<(), SignatureError> {
    let tested = pairwise_consistency_test(pk, sk);
    if tested.is_err() {
        pk.clear();
        sk.clear();
    }
    tested
}

/// [`accept_generated`] for a key generation that returns no `Result`.
///
/// # Panics
/// If the test fails, the keys zeroized and the module in the error state.
pub(in crate::slhdsa) fn assert_generated<P: SLHDSAParams>(
    pk: &mut SLHDSAPublicKey<P>,
    sk: &mut SLHDSAPrivateKey<P>,
) {
    if let Err(e) = accept_generated(pk, sk) {
        refuse(e)
    }
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    set_matches::<SLHDSA_SHA2_128fParams>(&kat.sha2)
        && set_matches::<SLHDSA_SHAKE_128fParams>(&kat.shake)
}

/// The three checks of one parameter set.
fn set_matches<P>(kat: &SetKat) -> bool
where
    P: SLHDSAParams<Seed = [u8; N]> + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    let mut sig = [0u8; SIG_LEN];
    keygen_matches::<P>(kat)
        && siggen_matches::<P>(kat, &mut sig)
        && sigver_matches::<P>(kat, &mut sig)
}

/// FIPS 205, Algorithm 18 (slh_keygen_internal): the private key of the three seeds is
/// `kat.keygen_sk`, all four of its parts, and the public key its public half.
fn keygen_matches<P>(kat: &SetKat) -> bool
where
    P: SLHDSAParams<Seed = [u8; N]> + PrivateKeyLen<SK_LEN>,
{
    let Ok(expected) = SLHDSAPrivateKey::<P>::from_bytes(&kat.keygen_sk) else {
        return false;
    };
    let mut pk = SLHDSAPublicKey::<P>::zeroized();
    let mut sk = SLHDSAPrivateKey::<P>::zeroized();
    sk.SK_seed.as_mut().copy_from_slice(&kat.sk_seed);
    sk.SK_prf.as_mut().copy_from_slice(&kat.sk_prf);
    sk.pk.PK_seed = kat.pk_seed;
    keygen_in_place(&mut pk, &mut sk);
    sk == expected && pk == expected.pk
}

/// FIPS 205, Algorithm 19 (slh_sign_internal), deterministic: the SHA-256 of the signature of
/// `kat.msg` under `kat.sk`, which is left in `sig`, is `kat.sig_sha256`.
fn siggen_matches<P>(kat: &SetKat, sig: &mut [u8; SIG_LEN]) -> bool
where
    P: SLHDSAParams + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    let Ok(sk) = SLHDSAPrivateKey::<P>::from_bytes(&kat.sk) else {
        return false;
    };
    slh_sign_internal::<P>(&[&kat.msg], &sk, None, sig);
    let mut digest = [0u8; 32];
    let mut hash = SHA256::default();
    hash.do_update(sig.as_slice());
    hash.do_final_out(&mut digest);
    digest == kat.sig_sha256
}

/// FIPS 205, Algorithm 20 (slh_verify_internal): `sig` verifies over `kat.msg` under the public
/// key in `kat.sk`, and does not with its last bit changed. The bit is changed in place and put
/// back, so that no second signature is held.
fn sigver_matches<P>(kat: &SetKat, sig: &mut [u8; SIG_LEN]) -> bool
where
    P: SLHDSAParams + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
{
    let Ok(sk) = SLHDSAPrivateKey::<P>::from_bytes(&kat.sk) else {
        return false;
    };
    let accepted = slh_verify_internal::<P>(&[&kat.msg], sig, &sk.pk);
    sig[SIG_LEN - 1] ^= 0x01;
    let rejected = !slh_verify_internal::<P>(&[&kat.msg], sig, &sk.pk);
    sig[SIG_LEN - 1] ^= 0x01;
    accepted && rejected
}

// None of these tests fails STATUS or enters the module error state, which are process-global and
// shared with every other unit test of the crate, except in a child process: a failed pair-wise
// consistency test enters the error state, and only the crate can hand key generation's last
// step a pair that does not belong together, so one test re-runs this test binary for the
// `#[ignore]`d one after it. The status, the gates and the error state are otherwise tested by
// the `slhdsa_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::slhdsa::hazmat::InternalSigningKey;
    use crate::slhdsa::slhdsa::{SLHDSA, SLHDSATrait};
    use bouncycastle_core::hazmat::FixedSeedRNG;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::traits::KeyPairGenerator;
    use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
    use core::cell::Cell;
    use std::collections::HashMap;
    use std::string::{String, ToString};
    use std::vec::Vec;

    type Sha2 = SLHDSA_SHA2_128fParams;
    type Shake = SLHDSA_SHAKE_128fParams;

    #[test]
    fn the_known_answers_pass() {
        assert!(kat_matches(&KAT));
    }

    /// The record of `file` for `parameter_set` with the given `tcId`, of a deterministic group
    /// if the file has both kinds.
    fn record(file: &str, parameter_set: &str, tc_id: &str) -> HashMap<String, String> {
        let contents = bc_test_data("pqc/crypto/slhdsa", file);
        let mut found: Vec<HashMap<String, String>> = contents
            .split("\n\n")
            .map(|block| {
                block
                    .lines()
                    .filter_map(|line| line.split_once(" = "))
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                    .collect::<HashMap<String, String>>()
            })
            .filter(|r| {
                r.get("parameterSet").map(String::as_str) == Some(parameter_set)
                    && r.get("tcId").map(String::as_str) == Some(tc_id)
                    && r.get("deterministic").is_none_or(|d| d == "true")
            })
            .collect();
        assert_eq!(found.len(), 1, "{file}, {parameter_set}, tcId {tc_id}");
        found.remove(0)
    }

    fn hex(record: &HashMap<String, String>, field: &str) -> Vec<u8> {
        bouncycastle_core::hex::decode(&record[field]).unwrap()
    }

    // Every compiled-in value is the one in bc-test-data's copy of the ACVP sample files, the
    // SHA-256 being of the file's signature.
    #[test]
    fn the_known_answers_are_the_acvp_records() {
        for (kat, set, keygen, siggen) in [
            (&KAT.sha2, "SLH-DSA-SHA2-128f", ("2622840", "1"), ("2622824", "6")),
            (&KAT.shake, "SLH-DSA-SHAKE-128f", ("2622846", "1"), ("2622830", "7")),
        ] {
            let r = record("SLH-DSA-keyGen.txt", set, keygen.1);
            assert_eq!((r["vsId"].as_str(), r["tgId"].as_str()), (keygen.0, "1"), "{set}");
            assert_eq!(hex(&r, "skSeed"), kat.sk_seed, "{set}");
            assert_eq!(hex(&r, "skPrf"), kat.sk_prf, "{set}");
            assert_eq!(hex(&r, "pkSeed"), kat.pk_seed, "{set}");
            assert_eq!(hex(&r, "sk"), kat.keygen_sk, "{set}");

            let r = record("SLH-DSA-sigGen.txt", set, siggen.1);
            assert_eq!((r["vsId"].as_str(), r["tgId"].as_str()), (siggen.0, "1"), "{set}");
            assert_eq!(r["deterministic"], "true", "{set}");
            assert_eq!(hex(&r, "sk"), kat.sk, "{set}");
            assert_eq!(hex(&r, "message"), kat.msg, "{set}");
            let signature = hex(&r, "signature");
            assert_eq!(signature.len(), SIG_LEN, "{set}");
            let mut digest = [0u8; 32];
            let mut hash = SHA256::default();
            hash.do_update(&signature);
            hash.do_final_out(&mut digest);
            assert_eq!(digest, kat.sig_sha256, "{set}");
        }
    }

    // Each check rejects a flipped bit in every byte of its vector, so no byte is dead weight, and
    // `kat_matches` fails if any one of them does, in either set.
    #[test]
    fn every_changed_byte_fails() {
        fn check<P>(good: &SetKat, kat_with: impl Fn(SetKat) -> Kat)
        where
            P: SLHDSAParams<Seed = [u8; N]> + PrivateKeyLen<SK_LEN> + SignatureLen<SIG_LEN>,
        {
            let keygen_fields = |kat: &mut SetKat, i| {
                flip(
                    &mut [&mut kat.sk_seed, &mut kat.sk_prf, &mut kat.pk_seed, &mut kat.keygen_sk],
                    i,
                )
            };
            for i in (0..3 * N + SK_LEN).step_by(quick(N / 2)) {
                let mut bad = *good;
                keygen_fields(&mut bad, i);
                assert!(!keygen_matches::<P>(&bad), "{} keyGen byte {i}", P::ALG_NAME);
            }
            let mut sig = [0u8; SIG_LEN];
            // A byte of each half of each part of the private key, the message and every byte of
            // the digest (with debug assertions on, a byte of each part and the digest's first
            // and last): any change to a signature's inputs changes all of it.
            let siggen_fields = |kat: &mut SetKat, i| {
                flip(&mut [&mut kat.sk, &mut kat.msg, &mut kat.sig_sha256], i)
            };
            let (key, digest) = ((0..SK_LEN).step_by(N / 2), SK_LEN + 1..SK_LEN + 1 + 32);
            for i in key.step_by(quick(2)).chain([SK_LEN]).chain(digest.step_by(quick(31))) {
                let mut bad = *good;
                siggen_fields(&mut bad, i);
                assert!(!siggen_matches::<P>(&bad, &mut sig), "{} sigGen byte {i}", P::ALG_NAME);
            }
            // A check that fails fails its set, and the set the whole.
            let (mut keygen, mut siggen) = (*good, *good);
            keygen_fields(&mut keygen, 0);
            siggen_fields(&mut siggen, SK_LEN + 1);
            for bad in [keygen, siggen] {
                assert!(!set_matches::<P>(&bad), "{}", P::ALG_NAME);
                assert!(!kat_matches(&kat_with(bad)), "{}", P::ALG_NAME);
            }
        }
        check::<Sha2>(&KAT.sha2, |sha2| Kat { sha2, ..KAT });
        check::<Shake>(&KAT.shake, |shake| Kat { shake, ..KAT });
    }

    // The verification check on its own: the signature the generation check leaves verifies, and
    // not under another key, over another message, or with any one bit of it changed, here one
    // in each 𝑛-byte element (in every sixteenth with debug assertions on); and a verifier that
    // accepted the changed signature would fail it.
    #[test]
    fn the_verification_check_tells_signatures_apart() {
        let kat = KAT.sha2;
        let mut sig = [0u8; SIG_LEN];
        assert!(siggen_matches::<Sha2>(&kat, &mut sig));
        assert!(sigver_matches::<Sha2>(&kat, &mut sig));
        // The signature is handed back as it was given.
        let mut again = [0u8; SIG_LEN];
        assert!(siggen_matches::<Sha2>(&kat, &mut again) && again == sig);

        let mut other_key = kat;
        other_key.sk[SK_LEN - 1] ^= 1;
        assert!(!sigver_matches::<Sha2>(&other_key, &mut sig), "PK.root");
        let mut other_key = kat;
        other_key.sk[2 * N] ^= 1;
        assert!(!sigver_matches::<Sha2>(&other_key, &mut sig), "PK.seed");
        let mut other_msg = kat;
        other_msg.msg[0] ^= 1;
        assert!(!sigver_matches::<Sha2>(&other_msg, &mut sig));
        for i in (0..SIG_LEN).step_by(quick(16) * N) {
            let mut bad = sig;
            bad[i] ^= 0x80;
            assert!(!sigver_matches::<Sha2>(&kat, &mut bad), "signature byte {i}");
        }
        // The signature whose last bit is changed is the one the check itself must see refused.
        let pk = SLHDSAPrivateKey::<Sha2>::from_bytes(&kat.sk).unwrap().pk;
        let mut changed = sig;
        changed[SIG_LEN - 1] ^= 1;
        assert!(slh_verify_internal::<Sha2>(&[&kat.msg], &sig, &pk));
        assert!(!slh_verify_internal::<Sha2>(&[&kat.msg], &changed, &pk));
    }

    /// The step of a sweep: 1, every case, in a build without debug assertions, and `step` in
    /// one with them, the unoptimised build, as FrodoKEM's `kat_cases_run` chooses its cases.
    fn quick(step: usize) -> usize {
        if cfg!(debug_assertions) { step } else { 1 }
    }

    std::thread_local! {
        /// The pair-wise consistency tests this thread has run.
        pub(super) static PCT_RUNS: Cell<usize> = const { Cell::new(0) };
    }

    // Every way of generating a key pair runs the pair-wise consistency test, once.
    #[test]
    fn every_key_generation_runs_the_consistency_test() {
        fn runs_once<T>(name: &str, generate: impl FnOnce() -> T) {
            let before = PCT_RUNS.get();
            generate();
            assert_eq!(PCT_RUNS.get() - before, 1, "{name}");
        }
        type Key = SLHDSAPrivateKey<Sha2>;
        runs_once("keygen", || SLHDSA::<Sha2>::keygen(&mut rng()).unwrap());
        runs_once("keygen_out", || {
            let (mut pk, mut sk) = (SLHDSAPublicKey::zeroized(), Key::zeroized());
            SLHDSA::<Sha2>::keygen_out(&mut rng(), &mut pk, &mut sk).unwrap()
        });
        runs_once("generate", || Key::generate(&mut rng()).unwrap());
        runs_once("generate_out", || Key::generate_out(&mut rng(), &mut Key::zeroized()).unwrap());
        runs_once("keygen_internal", || Key::keygen_internal(&[1; N], &[2; N], &[3; N]));
    }

    fn rng() -> FixedSeedRNG<[u8; 64]> {
        let mut rng = FixedSeedRNG::new([0x5a; 64]);
        rng.set_security_strength(SecurityStrength::_256bit);
        rng
    }

    // The pair-wise consistency test accepts the pair key generation makes and refuses a public
    // key that differs from the private key's in PK.seed or in PK.root. The comparison alone:
    // `accept_generated`, which also enters the error state, is in the child test below.
    #[test]
    fn the_consistency_check_tells_pairs_apart() {
        let (pk, sk) = SLHDSA::<Sha2>::keygen(&mut rng()).unwrap();
        assert!(pk == sk.pk);
        let mut other = pk.clone();
        other.PK_seed[0] ^= 1;
        assert!(other != sk.pk);
        let mut other = pk.clone();
        other.PK_root[N - 1] ^= 1;
        assert!(other != sk.pk);
    }

    #[test]
    fn a_failed_pct_in_key_generation_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "slhdsa::self_test::tests::child_a_failed_pct_enters_the_error_state",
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
        let (mut pk, mut sk) = SLHDSA::<Shake>::keygen(&mut rng()).unwrap();
        // Key generation's last step accepts the pair it made, and leaves it as it is.
        let (made_pk, made_sk) = (pk.clone(), sk.clone());
        assert_eq!(accept_generated(&mut pk, &mut sk), Ok(()));
        assert!(pk == made_pk && sk == made_sk);
        assert_eq!(error_state(), None);
        // Handed a public key whose PK.seed is not the private key's, it refuses both.
        pk.PK_seed[0] ^= 1;
        assert_eq!(accept_generated(&mut pk, &mut sk), Err(SignatureError::ConsistencyCheckFailed));
        assert!(pk == SLHDSAPublicKey::zeroized(), "the refused public key is zeroized");
        assert!(sk == SLHDSAPrivateKey::zeroized(), "the refused private key is zeroized");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::SLHDSA));
        assert_eq!(self_test_status(), SelfTestStatus::Failed);
        assert_eq!(
            SLHDSA::<Shake>::keygen(&mut rng()).err(),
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
