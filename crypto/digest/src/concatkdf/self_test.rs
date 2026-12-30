//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for the concatenation KDF, the one-step
//! KDF of SP 800-56C Rev. 2 Section 4, and the status that gates every approved instance of it.
//! Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the one-step KDF one and nothing else. FIPS 140-3 IG 10.3.A Resolution 8: "if the
//! module implements an approved KDA (SP 800-56C rev1 or rev2), the module shall perform at least
//! one CAST covering a SP 800-56Crev1 Section 4 one-step KDF (if implemented) ..., including at
//! least one auxiliary function for each." The one CAST, with SHA-512 as the auxiliary function,
//! gates the KDF over every SHA-2 and SHA-3 hash (`ConcatKDFParams::FIPS_GATED`).
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, the NIST
//! ACVP-Server `gen-val/json-files` at release v1.1.0.43 (commit `975de31e`; a case's `tcId`
//! changes between releases), `KDA-OneStep-Sp800-56Cr2`, `tgId` 26 (`auxFunction` SHA2-512,
//! `l` 1024, `fixedInfoPattern` `t||uPartyInfo||vPartyInfo||l`, `fixedInfoEncoding`
//! concatenation), `tcId` 126: `z`, and `dkm` from `expectedResults.json`. `FixedInfo` is built
//! as the pattern says: the case's `t`, party U's and party V's `partyId`, and `l` as a 32-bit
//! big-endian integer, as `tests/concatkdf_concatkdf_acvp.rs` builds it for the whole file.
//!
//! # How the KAT reaches the KDF before it is available
//!
//! The KAT drives the same [`KDF`] API an application would and the same derivation, but over
//! [`KatSHA512`], the SHA-2 self-test's ungated SHA-512, whose `ConcatKDFParams` leave
//! `FIPS_GATED` false. So neither this gate nor the SHA-512 gate is in its way, and the module
//! entering the error state mid-run fails the KAT's answer rather than panicking out of it. The KAT
//! runs SHA-512 itself, which IG 10.3.A Resolution 8 accepts: "The implementations of the
//! auxiliary functions used in the KDA CASTs do not require separate CASTs."
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answer. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! A gated instance derives only while the status reads `Passed` ([`require_passed`]). The first
//! derivation asked for before any run starts the self-test itself, so the CAST still runs before
//! the first use of the KDF, and one asked for during the first run waits for it. A re-run reads
//! `Passed` while it runs (IG 10.3.E Resolution 5), so the KDF stays available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;

use crate::concatkdf::{ConcatKDF, ConcatKDFParams};
use crate::sha2::{KatSHA512, SHA512};

/// The one-step KDF self-test status. Only [`self_test`] runs it, so only its KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::ConcatKDF);

/// A shared secret, `FixedInfo` and the keying material they derive.
#[derive(Clone, Copy)]
struct ConcatKdfKat {
    z: [u8; 115],
    fixed_info: [u8; 52],
    dkm: [u8; 128],
}

/// ACVP-Server v1.1.0.43 `KDA-OneStep-Sp800-56Cr2`, `tgId` 26, `tcId` 126: `z`,
/// `t || uPartyInfo || vPartyInfo || l` and `dkm`.
const KAT: ConcatKdfKat = ConcatKdfKat {
    z: [
        0xbf, 0xbf, 0xc3, 0x86, 0x5a, 0x36, 0x56, 0xe9, //
        0xe8, 0x8d, 0xbf, 0xc1, 0x73, 0xc0, 0x0a, 0x02, //
        0x2b, 0x3f, 0x66, 0x2d, 0x22, 0xb3, 0x4c, 0x6f, //
        0x93, 0x55, 0x52, 0xf5, 0x0f, 0x79, 0xa4, 0xc8, //
        0x34, 0x3d, 0x72, 0xbb, 0xe1, 0x78, 0x13, 0x52, //
        0xc4, 0x0a, 0x08, 0xf8, 0x22, 0x82, 0x41, 0x65, //
        0xfd, 0x40, 0x0c, 0x14, 0xda, 0x0e, 0xfa, 0x31, //
        0x7b, 0xa4, 0xfe, 0x6e, 0x89, 0x1b, 0xf3, 0xf0, //
        0x86, 0xe1, 0x43, 0xb5, 0x26, 0x07, 0x43, 0x38, //
        0x53, 0x40, 0x3c, 0x1d, 0xe5, 0xc8, 0x14, 0x91, //
        0xc3, 0xdc, 0x10, 0x03, 0x6a, 0x2a, 0xaa, 0x78, //
        0xf2, 0x98, 0xc3, 0x25, 0xb0, 0x67, 0x93, 0x00, //
        0x27, 0xed, 0xc0, 0x36, 0x14, 0x05, 0x42, 0x0e, //
        0x43, 0x76, 0x3e, 0x84, 0x87, 0xed, 0xc9, 0x3f, //
        0xc9, 0xae, 0xd5,
    ],
    fixed_info: [
        0x1d, 0x1c, 0x1a, 0xde, 0x47, 0x18, 0x58, 0xbb, //
        0x68, 0x16, 0x87, 0xae, 0x92, 0xc4, 0xc3, 0x0a, //
        0xec, 0x97, 0xe7, 0x54, 0xab, 0xb2, 0xef, 0xec, //
        0x13, 0x08, 0x31, 0x92, 0x70, 0x11, 0xda, 0xbd, //
        0x8c, 0xac, 0x0d, 0xfa, 0x1b, 0x9f, 0x26, 0x91, //
        0x16, 0x08, 0x72, 0xc9, 0xb1, 0xb1, 0xde, 0x4c, //
        0x00, 0x00, 0x04, 0x00,
    ],
    dkm: [
        0x1e, 0x4b, 0x83, 0x7e, 0x62, 0xed, 0x98, 0x51, //
        0xe9, 0x86, 0xb6, 0xdc, 0xeb, 0xd0, 0x43, 0x5f, //
        0xc6, 0x93, 0xff, 0xa7, 0x2f, 0x63, 0x09, 0x56, //
        0xef, 0x6c, 0xa1, 0x1d, 0x6c, 0x7e, 0x9d, 0xc1, //
        0xf4, 0x30, 0x56, 0x0f, 0x99, 0xe9, 0x93, 0x86, //
        0x4d, 0x4c, 0xc9, 0x0d, 0x6d, 0xbe, 0x3a, 0xeb, //
        0x34, 0xa4, 0x08, 0x67, 0xdb, 0xb6, 0x5d, 0x8c, //
        0x5f, 0x09, 0x3e, 0x98, 0x60, 0xf7, 0x3a, 0x6b, //
        0xab, 0xbd, 0x3f, 0xf1, 0x03, 0xe6, 0x55, 0xbc, //
        0xcb, 0x74, 0x41, 0x23, 0x46, 0x52, 0x55, 0xa2, //
        0x32, 0x33, 0x1f, 0x5b, 0x72, 0x6f, 0x23, 0x62, //
        0x66, 0x72, 0x22, 0x57, 0x2f, 0x08, 0x1a, 0x6a, //
        0xd5, 0x21, 0xf2, 0xd9, 0x6b, 0x1f, 0xa5, 0xec, //
        0xf1, 0xc0, 0x56, 0x37, 0x27, 0x95, 0xad, 0x38, //
        0x6c, 0x0b, 0x91, 0x29, 0xd7, 0x74, 0x75, 0x53, //
        0x8f, 0xfb, 0x36, 0x71, 0xab, 0x21, 0x69, 0xad,
    ],
};

/// Runs the one-step KDF self-test: the concatenation KDF over SHA-512 of an ACVP case against
/// its compiled-in keying material. If it has not run when the first instance over SHA-2 or
/// SHA-3 derives, that derivation runs it, and goes ahead only if it passes; after a failure
/// every such derivation returns `KDFError::SelfTestNotPassed`. It may be run again at any time;
/// once it has passed, the KDF stays available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if the output differs. The module is then in the
///   error state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running this self-test waits for that run and reports its
/// result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::traits::KDF;
/// use bouncycastle_digest::concatkdf::{ConcatKDF_SHA256, self_test, self_test_status};
///
/// self_test().expect("the one-step KDF self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
///
/// let z = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::SharedSecret)
///     .expect("a 32-byte shared secret");
/// let key = ConcatKDF_SHA256::new().derive_key::<32>(&z, b"context").expect("the KDF is available");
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

/// Where the one-step KDF self-test stands. An instance over SHA-2 or SHA-3 derives only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only this one.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every derivation of a gated instance passes through (`derive_keys_out`, under every
/// [`KDF`] method). It admits only in `Passed`. On first use (`NotRun`) it runs the self-test
/// itself, and while another thread's first run is in progress (`Running`) it waits for that run;
/// either way it then admits or refuses on the result. `Failed`, and the module error state,
/// refuse without running anything.
///
/// The KAT's instance is over [`KatSHA512`], which is not gated, so the run this starts never
/// re-enters the gate.
pub(crate) fn require_passed() -> Result<(), SelfTestStatus> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again. So does the hash's gate, which every derivation passes next.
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

/// The KDF over the ungated SHA-512, for the KAT only. `FIPS_GATED` keeps its default, false.
impl ConcatKDFParams for KatSHA512 {
    const CONCAT_KDF_ALG_NAME: &'static str = SHA512::CONCAT_KDF_ALG_NAME;
    /// The self-test's own hash passes no gate: not the module-wide one either, which, in a
    /// program built with `--cfg bouncycastle_fips_integrity`, would wait on the integrity test
    /// that runs over this hash.
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Ok(())
    }
}

/// [`self_test`]'s known-answer test over the given answers: whether the concatenation KDF over
/// SHA-512 derives `kat.dkm` from `kat.z` and `kat.fixed_info`. Separate from the run so that the
/// unit tests can check that a wrong answer fails without putting the test process in the error
/// state.
fn kat_matches(kat: &ConcatKdfKat) -> bool {
    // Z is the shared secret of a key agreement; its type decides only how the output is
    // labelled, not its bytes. The call cannot fail on these inputs, but a failure would be a
    // failed self-test.
    let Ok(z) = KeyMaterial::<115>::from_bytes_as_type(&kat.z, KeyType::SharedSecret) else {
        return false;
    };
    let mut dkm = KeyMaterial::<128>::new();
    ConcatKDF::<KatSHA512>::new().derive_key_out(&z, &kat.fixed_info, kat.dkm.len(), &mut dkm)
        == Ok(kat.dkm.len())
        && dkm.ref_to_bytes() == kat.dkm
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate. The status, the gate and the error state are
// tested by the `concatkdf_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    // Each byte of Z, FixedInfo and the derived keying material matters, so no byte of the
    // vector is dead weight.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..KAT.z.len() + KAT.fixed_info.len() + KAT.dkm.len() {
            let mut bad = KAT;
            let fields: [&mut [u8]; 3] = [&mut bad.z, &mut bad.fixed_info, &mut bad.dkm];
            let mut j = i;
            for field in fields {
                if j < field.len() {
                    field[j] ^= 1;
                    break;
                }
                j -= field.len();
            }
            assert!(!kat_matches(&bad), "byte {i}");
        }
    }
}
