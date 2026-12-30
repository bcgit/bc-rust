//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for the ANSI X9.63 KDF, and the status
//! that gates every approved instance of it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the X9.63 KDF one and nothing else. The ANSI X9.63 KDF (SEC 1 v2 Section 3.6.1) is
//! a CVL, which IG 10.3.A Resolution 9 exempts from a CAST ("This is a general rule.") except
//! where the IG says otherwise, and IG D.F Additional Comment 11 does: "Self-tests are required
//! for the CVL KDFs used as part of an approved key agreement scheme". ECC CDH derives through
//! this KDF. The one CAST, over SHA-512, gates the KDF over every SHA-2 hash
//! (`X963KDFParams::FIPS_GATED`).
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, the NIST
//! ACVP-Server `gen-val/json-files` at release v1.1.0.43 (commit `975de31e`; a case's `tcId`
//! changes between releases), `kdf-components-ansix9.63-1.0`, `tgId` 20 (`hashAlg` SHA2-512,
//! `sharedInfoLength` 1024, `keyDataLength` 1024, `fieldSize` 521), `tcId` 381: `z` and
//! `sharedInfo`, and `keyData` from `expectedResults.json`. A field size of 521 makes `z` a P-521
//! shared secret, of a curve the module's ECC CDH offers, which derives through this KDF over
//! SHA-512; that release has no SHA2-256 group with a field size other than 224.
//!
//! The keying data is 128 bytes, two SHA-512 hash values, so the KAT covers the increment of
//! `Counter` and the concatenation `K1 || K2` (SEC 1 v2 Section 3.6.1, Actions 4.2 and 5), which
//! keying data within one hash value would not. Of that release's other SHA2-512 groups with a
//! field size of 521, `tgId` 14 and 18 derive 32 bytes, half of one hash value, and `tgId` 16 has
//! an empty `sharedInfo`.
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
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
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
    key_data: [u8; 128],
}

/// ACVP-Server v1.1.0.43 `kdf-components-ansix9.63-1.0`, `tgId` 20 (`fieldSize` 521), `tcId`
/// 381: `z`, `sharedInfo` and `keyData`, which is two SHA-512 hash values long.
const KAT: X963KdfKat = X963KdfKat {
    z: [
        0xcb, 0x97, 0x70, 0x22, 0xd7, 0xdb, 0x8b, 0x95, //
        0x62, 0x34, 0x98, 0xeb, 0xb6, 0x19, 0xc9, 0xc7, //
        0xfe, 0xa9, 0x3e, 0x2d, 0x96, 0x43, 0x30, 0x51, //
        0x2c, 0x92, 0xc8, 0x31, 0x42, 0x80, 0x50, 0x97, //
        0x57, 0x70, 0x0c, 0xf7, 0x33, 0x52, 0xe5, 0xc6, //
        0xd5, 0x14, 0x65, 0x10, 0xd2, 0x67, 0xb3, 0xa4, //
        0x58, 0xc7, 0xdf, 0x2c, 0x08, 0xa5, 0x23, 0x58, //
        0x8e, 0x23, 0xf5, 0x3d, 0xa2, 0x61, 0x29, 0x47, //
        0xc5, 0x80,
    ],
    shared_info: [
        0x79, 0xaa, 0xc3, 0xc2, 0x97, 0x5d, 0x18, 0x2f, //
        0x89, 0xe9, 0x8d, 0xad, 0x80, 0x81, 0xc8, 0xf1, //
        0x17, 0x50, 0xa6, 0x46, 0xbd, 0xb7, 0x35, 0x58, //
        0x2f, 0x37, 0xfb, 0x2b, 0x1a, 0xed, 0x01, 0x5d, //
        0x9a, 0x40, 0xd8, 0xbd, 0x1a, 0xb3, 0xf9, 0xd6, //
        0x3c, 0x5e, 0xb8, 0x77, 0x3f, 0x32, 0x83, 0x2c, //
        0xba, 0x8e, 0xce, 0x74, 0x4a, 0x6b, 0x15, 0x51, //
        0x67, 0xde, 0x76, 0x90, 0x33, 0x55, 0x8e, 0x41, //
        0x60, 0xcc, 0xdf, 0x03, 0xad, 0x82, 0x80, 0xe5, //
        0xc5, 0xf1, 0xb1, 0xd3, 0x09, 0x9d, 0x36, 0xa6, //
        0xc8, 0x2f, 0x81, 0xa9, 0x2e, 0x62, 0x29, 0x7a, //
        0x44, 0x85, 0x3f, 0x9b, 0x99, 0xbe, 0xc7, 0xee, //
        0x32, 0xc1, 0x14, 0x75, 0xd8, 0x4b, 0x5b, 0x3b, //
        0x37, 0xfd, 0xd6, 0x74, 0xe5, 0x5a, 0xd7, 0xa7, //
        0x79, 0x10, 0x4f, 0xfb, 0x43, 0xc0, 0x02, 0x75, //
        0x42, 0xb8, 0x4f, 0x09, 0xbd, 0xb7, 0xe2, 0x9c,
    ],
    key_data: [
        0x32, 0xf8, 0x3f, 0x0a, 0x31, 0xd8, 0x9c, 0xba, //
        0x3e, 0xb2, 0xf4, 0x9b, 0x6d, 0x8b, 0x75, 0xfb, //
        0xa4, 0x28, 0x90, 0xc5, 0xa1, 0xeb, 0x3b, 0x55, //
        0xd2, 0x03, 0xca, 0x2a, 0x61, 0x37, 0xee, 0xf9, //
        0xd1, 0xcb, 0xb9, 0xef, 0x12, 0x69, 0x27, 0xb7, //
        0x86, 0x41, 0x9e, 0x03, 0xd3, 0x31, 0x6c, 0x83, //
        0x5e, 0x48, 0xc2, 0x70, 0x2c, 0xc5, 0xb9, 0x90, //
        0x23, 0x66, 0xfb, 0x5d, 0xfe, 0x82, 0x80, 0x10, //
        0x0c, 0xd2, 0x5b, 0xa9, 0xd1, 0x97, 0x61, 0x2b, //
        0x10, 0x04, 0x92, 0x92, 0x5e, 0xb9, 0x87, 0xb6, //
        0x36, 0x48, 0x5d, 0x34, 0x47, 0xeb, 0xda, 0xae, //
        0xd4, 0x8c, 0x87, 0xae, 0x22, 0x84, 0xd7, 0x21, //
        0xc4, 0x70, 0x0e, 0x07, 0xcf, 0x30, 0x39, 0x3e, //
        0xdf, 0x87, 0x37, 0x9a, 0xfc, 0x14, 0x15, 0x66, //
        0x36, 0xf8, 0x4d, 0x8b, 0x82, 0x68, 0x1d, 0x65, //
        0xa5, 0x92, 0x2d, 0x54, 0xdd, 0x36, 0x04, 0x16,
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
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        crate::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&KAT)))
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
impl X963KDFParams for KatSHA512 {
    const X963KDF_ALG_NAME: &'static str = SHA512::X963KDF_ALG_NAME;
    /// The self-test's own hash passes no gate: not the module-wide one either, which, in a
    /// program built with `--cfg bouncycastle_fips_integrity`, would wait on the integrity test
    /// that runs over this hash.
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Ok(())
    }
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
    let mut key_data = KeyMaterial::<128>::new();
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
