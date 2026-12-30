//! The FIPS 140-3 cryptographic algorithm self-tests (CASTs) for SHA-256 and SHA-512, and the
//! statuses that gate every SHA-2 hash on them. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the SHA-2 ones and nothing else. FIPS 140-3 IG 10.3.A Resolution 2 asks for "a CAST
//! for SHA-256" and "a CAST for SHA-512", and for a SHA-224, SHA-384 or SHA-512/t CAST only when
//! that hash is implemented without SHA-256 or SHA-512. So SHA-224 is gated on the SHA-256 status
//! and SHA-384, SHA-512/224, SHA-512/256 and every other SHA-512/t on the SHA-512 status.
//!
//! # Known-answer vectors
//!
//! Compiled in as constants ([`SHA256_KAT`], [`SHA512_KAT`]); no file is read. Each was copied
//! from, and checked against, CAVP *SHA Test Vectors for Hashing Byte-Oriented Messages*
//! (`shabytetestvectors.zip`, from
//! <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>):
//!
//! * SHA-256: file `SHA256ShortMsg.rsp`, `[L = 32]`, `Len = 24`: Msg and MD.
//! * SHA-512: file `SHA512ShortMsg.rsp`, `[L = 64]`, `Len = 24`: Msg and MD.
//!
//! # How the KAT reaches SHA-2 before SHA-2 is available
//!
//! The KATs drive the same `Hash` API an application would (`do_update`, `do_final_out`) and the
//! same compression functions, but over [`KatSHA256Params`] and [`KatSHA512Params`], private
//! parameter sets with the SHA-256 and SHA-512 initial hash values whose hashes skip the gate in
//! `new` and the error-state check in their updates and finals. So no hash of the public types
//! exists before the self-test has passed, and the module entering the error state mid-run fails
//! the KAT's answer rather than panicking out of it.
//!
//! # The statuses
//!
//! [`SHA256_STATUS`] and [`SHA512_STATUS`] are private to this module: only the self-tests can
//! move them to `Passed`, and only by producing the known answers. A failure puts the whole module
//! in the error state through `bouncycastle_core::fips::enter_error_state`, which every
//! self-tested algorithm's gate reads, for the life of the process.
//!
//! A hash can be created only while its family's status reads `Passed` ([`passed`]). The first
//! hash asked for before any run starts the self-test itself, so the CAST still runs before the
//! first use of the family, and a hash asked for during the first run waits for it. The hash
//! constructors are infallible, so there a refusal panics ([`require_sha256_passed`]);
//! `from_suspended` returns it as `SuspendableError::SelfTestNotPassed` ([`sha256_passed`]). A
//! re-run reads `Passed` while it runs (IG 10.3.E Resolution 5 lets a repeated CAST run in the
//! background), so hashes stay available through one.

#[cfg(bouncycastle_fips_integrity)]
use bouncycastle_core::fips::error_state;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, Hash, HashAlgParams};

use super::sha256::SHA256_H0;
use super::sha512::SHA512_H0;
use super::{
    SHA256InitValue, SHA256Internal, SHA256Params, SHA512InitValue, SHA512Internal, SHA512Params,
    sealed,
};

/// The SHA-256 self-test status, gating SHA-224 and SHA-256. Only [`sha256_self_test`] runs it.
static SHA256_STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::SHA256);
/// The SHA-512 self-test status, gating SHA-384, SHA-512 and SHA-512/t. Only
/// [`sha512_self_test`] runs it.
static SHA512_STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::SHA512);

/// A message and its digest.
#[derive(Clone, Copy)]
struct HashKat<const MD_LEN: usize> {
    msg: [u8; 3],
    md: [u8; MD_LEN],
}

/// CAVP SHA256ShortMsg.rsp, [L = 32], Len = 24: Msg, MD.
const SHA256_KAT: HashKat<32> = HashKat {
    msg: [0xb4, 0x19, 0x0e],
    md: [
        0xdf, 0xf2, 0xe7, 0x30, 0x91, 0xf6, 0xc0, 0x5e, //
        0x52, 0x88, 0x96, 0xc4, 0xc8, 0x31, 0xb9, 0x44, //
        0x86, 0x53, 0xdc, 0x2f, 0xf0, 0x43, 0x52, 0x8f, //
        0x67, 0x69, 0x43, 0x7b, 0xc7, 0xb9, 0x75, 0xc2,
    ],
};

/// The answers [`sha256_self_test`] runs against: [`SHA256_KAT`], except in a fault-induction
/// build (`--cfg 'bouncycastle_fips_corrupt_kat="sha256"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the digest
/// is wrong, so that the self-test fails as it would on a fault in the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "sha256"))]
const SHA256_SELF_TEST_KAT: HashKat<32> = SHA256_KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "sha256")]
const SHA256_SELF_TEST_KAT: HashKat<32> = {
    let mut kat = SHA256_KAT;
    kat.md[0] ^= 0x01;
    kat
};

/// CAVP SHA512ShortMsg.rsp, [L = 64], Len = 24: Msg, MD.
const SHA512_KAT: HashKat<64> = HashKat {
    msg: [0x0a, 0x55, 0xdb],
    md: [
        0x79, 0x52, 0x58, 0x5e, 0x53, 0x30, 0xcb, 0x24, //
        0x7d, 0x72, 0xba, 0xe6, 0x96, 0xfc, 0x8a, 0x6b, //
        0x0f, 0x7d, 0x08, 0x04, 0x57, 0x7e, 0x34, 0x7d, //
        0x99, 0xbc, 0x1b, 0x11, 0xe5, 0x2f, 0x38, 0x49, //
        0x85, 0xa4, 0x28, 0x44, 0x93, 0x82, 0x30, 0x6a, //
        0x89, 0x26, 0x1a, 0xe1, 0x43, 0xc2, 0xf3, 0xfb, //
        0x61, 0x38, 0x04, 0xab, 0x20, 0xb4, 0x2d, 0xc0, //
        0x97, 0xe5, 0xbf, 0x4a, 0x96, 0xef, 0x91, 0x9b,
    ],
};

/// The answers [`sha512_self_test`] runs against: [`SHA512_KAT`], except in a fault-induction
/// build with `--cfg 'bouncycastle_fips_corrupt_kat="sha512"'`, as [`SHA256_SELF_TEST_KAT`] is
/// for SHA-256.
#[cfg(not(bouncycastle_fips_corrupt_kat = "sha512"))]
const SHA512_SELF_TEST_KAT: HashKat<64> = SHA512_KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "sha512")]
const SHA512_SELF_TEST_KAT: HashKat<64> = {
    let mut kat = SHA512_KAT;
    kat.md[0] ^= 0x01;
    kat
};

/// Runs the SHA-256 self-test, which covers SHA-224 and SHA-256: SHA-256 of a CAVP message
/// (`SHA256ShortMsg.rsp`, `Len = 24`) against its compiled-in digest. If it has not run when the
/// first SHA-224 or SHA-256 hash is made, the hash's constructor runs it, and panics if it fails.
/// It may be run again at any time; once it has passed, the hashes stay available while it runs
/// again.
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
/// A call made while another thread is running the SHA-256 self-test waits for that run and
/// reports its result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::traits::HashOneShot;
/// use bouncycastle_digest::sha2::{SHA256, sha256_self_test, sha256_self_test_status};
///
/// sha256_self_test().expect("the SHA-256 self-test passes");
/// assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);
/// let digest = SHA256::hash(b"abc");
/// ```
pub fn sha256_self_test() -> Result<(), SelfTestError> {
    SHA256_STATUS.run(|| sha256_matches(opaque(&SHA256_SELF_TEST_KAT)))
}

/// Runs the SHA-512 self-test, which covers SHA-384, SHA-512 and SHA-512/t: SHA-512 of a CAVP
/// message (`SHA512ShortMsg.rsp`, `Len = 24`) against its compiled-in digest. Otherwise as
/// [`sha256_self_test`], for those hashes.
///
/// # Errors
/// As [`sha256_self_test`].
pub fn sha512_self_test() -> Result<(), SelfTestError> {
    SHA512_STATUS.run(|| sha512_matches(opaque(&SHA512_SELF_TEST_KAT)))
}

/// Where the SHA-256 self-test, which gates SHA-224 and SHA-256, stands. The hashes can be
/// created only in [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading
/// while it runs. [`SelfTestStatus::Failed`] once any self-tested algorithm has failed.
pub fn sha256_self_test_status() -> SelfTestStatus {
    SHA256_STATUS.get()
}

/// Where the SHA-512 self-test, which gates SHA-384, SHA-512 and SHA-512/t, stands. As
/// [`sha256_self_test_status`], for those hashes.
pub fn sha512_self_test_status() -> SelfTestStatus {
    SHA512_STATUS.get()
}

/// The gate every SHA-224 and SHA-256 hash is created through (`SHA256Internal::new`, and so
/// `Default` and the one-shots): [`passed`] on the SHA-256 self-test, panicking on a refusal.
///
/// # Panics
/// Unless the self-test has passed: the hash constructors return no `Result`.
pub(crate) fn require_sha256_passed() {
    require_passed(&SHA256_STATUS, sha256_self_test);
}

/// The gate every SHA-384, SHA-512 and SHA-512/t hash is created through. As
/// [`require_sha256_passed`], on the SHA-512 self-test.
///
/// # Panics
/// As [`require_sha256_passed`].
pub(crate) fn require_sha512_passed() {
    require_passed(&SHA512_STATUS, sha512_self_test);
}

/// The SHA-256 gate of a call that can return the refusal (`from_suspended`, and the HMAC and
/// KDF gates over SHA-224 and SHA-256): [`passed`] on the SHA-256 self-test.
///
/// # Errors
/// The status, never `Passed`, unless the self-test (and, with the integrity cfg, the software
/// integrity test) has passed.
pub(crate) fn sha256_passed() -> Result<(), SelfTestStatus> {
    passed(&SHA256_STATUS, sha256_self_test).map_err(Refusal::status)
}

/// As [`sha256_passed`], on the SHA-512 self-test, for SHA-384, SHA-512 and SHA-512/t.
///
/// # Errors
/// As [`sha256_passed`].
pub(crate) fn sha512_passed() -> Result<(), SelfTestStatus> {
    passed(&SHA512_STATUS, sha512_self_test).map_err(Refusal::status)
}

/// Why [`passed`] refused.
enum Refusal {
    /// The family's self-test is in this status, never `Passed`.
    SelfTest(SelfTestStatus),
    /// The software integrity test, or a validated build's module integrity check, has not passed.
    #[cfg(bouncycastle_fips_integrity)]
    Integrity(SelfTestError),
}

impl Refusal {
    /// The status a `Result`-returning caller reports: the self-test's, or the one the
    /// integrity test refused with.
    fn status(self) -> SelfTestStatus {
        match self {
            Self::SelfTest(status) => status,
            #[cfg(bouncycastle_fips_integrity)]
            Self::Integrity(e) => e.status(),
        }
    }
}

/// [`passed`], panicking on a refusal.
fn require_passed(cell: &SelfTestStatusCell, self_test: fn() -> Result<(), SelfTestError>) {
    match passed(cell, self_test) {
        Ok(()) => {}
        Err(Refusal::SelfTest(status)) => crate::fips_gate::refuse("SHA-2", status),
        #[cfg(bouncycastle_fips_integrity)]
        Err(Refusal::Integrity(e))
            if error_state() == Some(SelfTestedAlgorithm::SoftwareIntegrity) =>
        {
            panic!("SHA-2 cannot be used ({e:?}): {}", crate::integrity::FAILURE_HELP)
        }
        // The integrity test did not fail. Either a self-test it runs first did (SHA-512's or
        // HMAC's), and the error state names it, or a validated build is waiting for its start-up
        // call.
        #[cfg(bouncycastle_fips_integrity)]
        Err(Refusal::Integrity(e)) => crate::fips_gate::refuse("SHA-2", e.status()),
    }
}

/// Admits only in `Passed`, and, in a program built with `--cfg bouncycastle_fips_integrity`,
/// only once the software integrity test has passed too (`crate::integrity`). On first use
/// (`NotRun`) it runs the self-test itself, and while another thread's first run is in progress
/// (`Running`) it waits for that run; either way it then admits or refuses on the result.
/// `Failed`, and the module error state, refuse without running anything. The KATs' hashes do
/// not come through here, so the run this starts never re-enters it.
fn passed(
    cell: &SelfTestStatusCell,
    self_test: fn() -> Result<(), SelfTestError>,
) -> Result<(), Refusal> {
    match cell.get() {
        SelfTestStatus::Passed => {}
        SelfTestStatus::NotRun | SelfTestStatus::Running => {
            // `Failed`: the run failed, or the module entered the error state meanwhile.
            self_test().map_err(|_| Refusal::SelfTest(cell.get()))?
        }
        SelfTestStatus::Failed => return Err(Refusal::SelfTest(SelfTestStatus::Failed)),
    }
    // The software integrity test is built on SHA-512, so it cannot run before the SHA-2
    // self-tests; it gates the hashes here instead, after them. Its run reaches SHA-512 through
    // the ungated KAT hash, so it does not come back through here.
    #[cfg(bouncycastle_fips_integrity)]
    crate::integrity::require_passed().map_err(Refusal::Integrity)?;
    Ok(())
}

/// SHA-256 for the self-tests' hashes only: the SHA-256 initial hash value and output length,
/// over the same compression function, without the gate. Also the hash of the HKDF self-test,
/// whose KAT must reach SHA-256 without the SHA-256 gate.
#[derive(Clone)]
pub(crate) struct KatSHA256Params;

impl sealed::Sealed for KatSHA256Params {
    const FIPS_GATED: bool = false;
}
impl Algorithm for KatSHA256Params {
    const ALG_NAME: &'static str = SHA256Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SHA256Params::MAX_SECURITY_STRENGTH;
}
impl HashAlgParams for KatSHA256Params {
    const OUTPUT_LEN: usize = SHA256Params::OUTPUT_LEN;
    const BLOCK_LEN: usize = SHA256Params::BLOCK_LEN;
}
impl SHA256InitValue for KatSHA256Params {
    const H0: [u32; 8] = SHA256_H0;
}

/// SHA-512 for the self-tests' hashes only, as [`KatSHA256Params`] is for SHA-256. Also the hash
/// of the HMAC, one-step KDF and X9.63 KDF self-tests and of the software integrity test, which
/// must reach SHA-512 without the SHA-512 gate.
#[derive(Clone)]
pub(crate) struct KatSHA512Params;

impl sealed::Sealed for KatSHA512Params {
    const FIPS_GATED: bool = false;
}
impl Algorithm for KatSHA512Params {
    const ALG_NAME: &'static str = SHA512Params::ALG_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SHA512Params::MAX_SECURITY_STRENGTH;
}
impl HashAlgParams for KatSHA512Params {
    const OUTPUT_LEN: usize = SHA512Params::OUTPUT_LEN;
    const BLOCK_LEN: usize = SHA512Params::BLOCK_LEN;
}
impl SHA512InitValue for KatSHA512Params {
    const H0: [u64; 8] = SHA512_H0;
}

/// Ungated SHA-256, for the self-tests.
pub(crate) type KatSHA256 = SHA256Internal<KatSHA256Params>;

/// Ungated SHA-512, for the self-tests.
pub(crate) type KatSHA512 = SHA512Internal<KatSHA512Params>;

/// Whether SHA-256 of `kat.msg` is `kat.md`.
fn sha256_matches(kat: &HashKat<32>) -> bool {
    let mut hash = KatSHA256::new();
    hash.do_update(&kat.msg);
    let mut md = [0u8; 32];
    hash.do_final_out(&mut md) == md.len() && md == kat.md
}

/// Whether SHA-512 of `kat.msg` is `kat.md`.
fn sha512_matches(kat: &HashKat<64>) -> bool {
    let mut hash = KatSHA512::new();
    hash.do_update(&kat.msg);
    let mut md = [0u8; 64];
    hash.do_final_out(&mut md) == md.len() && md == kat.md
}

// None of these tests touches the statuses or the module error state, which are process-global
// and shared with every other unit test of the crate: they check the answers through the checks.
// The statuses, the gates and the error state are tested by the `sha2_fips_*` integration tests,
// one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answers_pass() {
        assert!(sha256_matches(&SHA256_KAT));
        assert!(sha512_matches(&SHA512_KAT));
    }

    // Each check rejects a flipped bit in every byte of its message and its digest, so no byte of
    // a vector is dead weight.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..SHA256_KAT.msg.len() + SHA256_KAT.md.len() {
            let mut bad = SHA256_KAT;
            match i.checked_sub(bad.msg.len()) {
                None => bad.msg[i] ^= 1,
                Some(j) => bad.md[j] ^= 1,
            }
            assert!(!sha256_matches(&bad), "SHA-256 byte {i}");
        }
        for i in 0..SHA512_KAT.msg.len() + SHA512_KAT.md.len() {
            let mut bad = SHA512_KAT;
            match i.checked_sub(bad.msg.len()) {
                None => bad.msg[i] ^= 1,
                Some(j) => bad.md[j] ^= 1,
            }
            assert!(!sha512_matches(&bad), "SHA-512 byte {i}");
        }
    }
}
