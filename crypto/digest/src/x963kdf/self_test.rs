//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for the ANSI X9.63 KDF, and the status
//! that gates every approved instance of it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the X9.63 KDF one and nothing else. The ANSI X9.63 KDF (SEC 1 v2 Section 3.6.1) is
//! a CVL, which IG 10.3.A Resolution 9 exempts from a CAST ("This is a general rule.") except
//! where the IG says otherwise, and IG D.F Additional Comment 11 does: "Self-tests are required for the CVL
//! KDFs used as part of an approved key agreement scheme". ECC CDH derives through this KDF. The
//! one CAST, over SHA-512, gates the KDF over every SHA-2 hash (`X963KDFParams::FIPS_GATED`).
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, the NIST
//! ACVP-Server `gen-val/json-files` at release v1.1.0.43 (commit `975de31e`; a case's `tcId`
//! changes between releases), `kdf-components-ansix9.63-1.0`, `tgId` 18 (`hashAlg` SHA2-512,
//! `sharedInfoLength` 1024, `keyDataLength` 256, `fieldSize` 521), `tcId` 341: `z` and
//! `sharedInfo`, and `keyData` from `expectedResults.json`. A field size of 521 makes `z` a P-521
//! shared secret, of a curve the module's ECC CDH offers, which derives through this KDF over
//! SHA-512; that release has no SHA2-256 group with a field size other than 224.
//!
//! # How the KAT reaches the KDF before it is available
//!
//! The KAT drives the same [`KDF`] API an application would and the same derivation, but over
//! [`KatSHA512`], the SHA-2 self-test's ungated SHA-512, whose `X963KDFParams` leave
//! `FIPS_GATED` false. So neither this gate nor the SHA-512 gate is in its way, and the module
//! entering the error state mid-run fails the KAT's answer rather than panicking out of it. The
//! KAT runs SHA-512 itself, so it self-tests the hash as part of the KDF (IG 10.3.A
//! GeneralNote3).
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
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::KDF;

use crate::sha2::{KatSHA512, SHA512};
use crate::x963kdf::{X963KDF, X963KDFParams};

/// The X9.63 KDF self-test status. Only [`self_test`] runs it, so only its KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::X963KDF);

/// A shared secret, `SharedInfo` and the keying data they derive.
#[derive(Clone, Copy)]
struct X963KdfKat {
    z: [u8; 66],
    shared_info: [u8; 128],
    key_data: [u8; 32],
}

/// ACVP-Server v1.1.0.43 `kdf-components-ansix9.63-1.0`, `tgId` 18 (`fieldSize` 521), `tcId`
/// 341: `z`, `sharedInfo` and `keyData`.
const KAT: X963KdfKat = X963KdfKat {
    z: [
        0x73, 0x6c, 0x73, 0xbc, 0xc3, 0x39, 0x5b, 0xc7, //
        0x61, 0x2e, 0xb1, 0x4a, 0xf3, 0xa4, 0xa6, 0xaf, //
        0xbe, 0x9c, 0xd0, 0xc0, 0x33, 0x68, 0x7e, 0xb7, //
        0x7a, 0x18, 0x3a, 0xda, 0x34, 0xc7, 0x40, 0x8c, //
        0x3b, 0x2d, 0x13, 0x00, 0xa9, 0x76, 0x7c, 0xe9, //
        0x50, 0x33, 0xd9, 0xd8, 0xe2, 0x37, 0x29, 0xcf, //
        0xe4, 0xa3, 0x3a, 0xf6, 0x91, 0x3d, 0xbf, 0x06, //
        0x6d, 0x1c, 0xb2, 0xc0, 0x22, 0xac, 0x7b, 0x3a, //
        0x87, 0x80,
    ],
    shared_info: [
        0xf0, 0x5e, 0x6d, 0x53, 0x4c, 0x2e, 0x17, 0x8f, //
        0x3c, 0x8e, 0x95, 0x65, 0xb2, 0xb4, 0x2e, 0xcc, //
        0xaa, 0x5e, 0x01, 0x4d, 0xa7, 0x84, 0x32, 0xd3, //
        0xaa, 0xf2, 0xcd, 0xe7, 0x18, 0x3e, 0x1c, 0x4b, //
        0xfa, 0x1f, 0x80, 0x7a, 0x85, 0x44, 0x58, 0x91, //
        0xe0, 0x00, 0x91, 0x70, 0xe3, 0xc0, 0x65, 0x4d, //
        0xec, 0x7b, 0xa8, 0xc5, 0xaf, 0xbc, 0x7c, 0x70, //
        0xd8, 0xf2, 0x98, 0xa4, 0xbf, 0xf8, 0x90, 0xce, //
        0xff, 0x78, 0x26, 0x18, 0x02, 0x1b, 0x47, 0x53, //
        0x23, 0xb0, 0x09, 0x23, 0xf5, 0x0a, 0xc6, 0x42, //
        0x97, 0x8d, 0xdf, 0xa9, 0x0d, 0x1b, 0xc4, 0x20, //
        0x38, 0x82, 0x95, 0xcd, 0x98, 0x7b, 0x42, 0xea, //
        0x24, 0x87, 0x7b, 0xaa, 0x03, 0xfc, 0xda, 0xcc, //
        0x24, 0xb5, 0xe0, 0x73, 0xdc, 0xb4, 0xf2, 0x6e, //
        0xc0, 0x30, 0x20, 0x01, 0xe2, 0xb4, 0x55, 0x7a, //
        0x22, 0x29, 0x14, 0xdd, 0xe7, 0x6c, 0x09, 0x04,
    ],
    key_data: [
        0x6b, 0xaf, 0xe9, 0xe1, 0x27, 0x31, 0xc7, 0xfc, //
        0x8c, 0xfd, 0x16, 0xa2, 0xd5, 0x0a, 0xb5, 0xb5, //
        0x2e, 0x19, 0x65, 0x7e, 0x64, 0x6f, 0x35, 0x04, //
        0xc2, 0xd5, 0x10, 0xb7, 0x0f, 0xfb, 0x07, 0xfc,
    ],
};

/// Runs the X9.63 KDF self-test: the KDF over SHA-512 of an ACVP case against its compiled-in
/// keying data. If it has not run when the first instance over SHA-2 derives, that derivation
/// runs it, and goes ahead only if it passes; after a failure every such derivation returns
/// `KDFError::SelfTestNotPassed`. It may be run again at any time; once it has passed, the KDF
/// stays available while it runs again.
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
/// use bouncycastle_digest::x963kdf::{X963KDF_SHA256, self_test, self_test_status};
///
/// self_test().expect("the X9.63 KDF self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
///
/// let z = KeyMaterial::<32>::from_bytes_as_type(&[0x5A; 32], KeyType::SharedSecret)
///     .expect("a 32-byte shared secret");
/// let key = X963KDF_SHA256::new().derive_key::<32>(&z, b"context").expect("the KDF is available");
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    STATUS.run(|| kat_matches(&KAT))
}

/// Where the X9.63 KDF self-test stands. An instance over SHA-2 derives only in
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
        SelfTestStatus::Passed => Ok(()),
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            Ok(()) => Ok(()),
            // `Failed`: the run failed, or the module entered the error state meanwhile.
            Err(_) => Err(STATUS.get()),
        },
        SelfTestStatus::Failed => Err(SelfTestStatus::Failed),
    }
}

/// The KDF over the ungated SHA-512, for the KAT only. `FIPS_GATED` keeps its default, false.
impl X963KDFParams for KatSHA512 {
    const X963KDF_ALG_NAME: &'static str = SHA512::X963KDF_ALG_NAME;
}

/// [`self_test`]'s known-answer test over the given answers: whether the X9.63 KDF over SHA-512
/// derives `kat.key_data` from `kat.z` and `kat.shared_info`. Separate from the run so that the
/// unit tests can check that a wrong answer fails without putting the test process in the error
/// state.
fn kat_matches(kat: &X963KdfKat) -> bool {
    // Z is the shared secret of a key agreement; its type decides only how the output is
    // labelled, not its bytes. The call cannot fail on these inputs, but a failure would be a
    // failed self-test.
    let Ok(z) = KeyMaterial::<66>::from_bytes_as_type(&kat.z, KeyType::SharedSecret) else {
        return false;
    };
    let mut key_data = KeyMaterial::<32>::new();
    let len = kat.key_data.len();
    X963KDF::<KatSHA512>::new().derive_key_out(&z, &kat.shared_info, len, &mut key_data) == Ok(len)
        && key_data.ref_to_bytes() == kat.key_data
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate. The status, the gate and the error state are
// tested by the `x963kdf_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    // Each byte of Z, SharedInfo and the keying data matters, so no byte of the vector is dead
    // weight.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..KAT.z.len() + KAT.shared_info.len() + KAT.key_data.len() {
            let mut bad = KAT;
            let fields: [&mut [u8]; 3] = [&mut bad.z, &mut bad.shared_info, &mut bad.key_data];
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
