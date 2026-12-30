//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for HKDF, and the status that gates
//! every approved HKDF on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the HKDF one and nothing else. FIPS 140-3 IG 10.3.A Resolution 8: "if the module
//! implements an approved KDA (SP 800-56C rev1 or rev2), the module shall perform at least one
//! CAST covering a SP 800-56Crev1 Section 4 one-step KDF (if implemented) and another CAST
//! covering a SP 800-56Crev1 Section 5 two-step KDF (if implemented), including at least one
//! auxiliary function for each." HKDF is the two-step KDF here: SP 800-56C Rev. 2 Section 5.1
//! says "[RFC 5869] specifies a version of the above extraction-then-expansion key-derivation
//! procedure using HMAC for both the extraction and expansion steps". The one CAST, over
//! HMAC-SHA-256, gates the HKDF over every SHA-2 and SHA-3 hash (`HMACParams::FIPS_GATED`).
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, RFC 5869
//! (<https://www.rfc-editor.org/rfc/rfc5869.txt>), Appendix A.1 "Test Case 1" (SHA-256): IKM,
//! salt, info and OKM (L = 42), extract and expand together.
//!
//! # How the KAT reaches HKDF before HKDF is available
//!
//! The KAT drives the same HKDF API an application would (`extract_and_expand_out`) and the same
//! HKDF and HMAC code, but over [`KatSHA256`], the SHA-2 self-test's ungated SHA-256, whose
//! `HMACParams` leave `FIPS_GATED` false. So neither the HKDF gate, the HMAC gate nor the SHA-256
//! gate is in its way, and the module entering the error state mid-run fails the KAT's answer
//! rather than panicking out of it. The KAT runs HMAC-SHA-256 and SHA-256 itself, so it
//! self-tests them as part of HKDF (IG 10.3.A GeneralNote3, and Resolution 8: "The
//! implementations of the auxiliary functions used in the KDA CASTs do not require separate
//! CASTs").
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answer. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! A gated HKDF derives only while the status reads `Passed` ([`require_passed`]). The first
//! derivation asked for before any run starts the self-test itself, so the CAST still runs before
//! the first use of HKDF, and one asked for during the first run waits for it. A re-run reads
//! `Passed` while it runs (IG 10.3.E Resolution 5), so HKDF stays available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::HashAlgParams;

use crate::hkdf::{HKDF, HKDFParams};
use crate::hmac::HMACParams;
use crate::sha2::{KatSHA256, SHA256};

/// The HKDF self-test status. Only [`self_test`] runs it, so only the HKDF KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::HKDF);

/// The inputs and output of one extract-and-expand.
#[derive(Clone, Copy)]
struct HkdfKat {
    ikm: [u8; 22],
    salt: [u8; 13],
    info: [u8; 10],
    okm: [u8; 42],
}

/// RFC 5869 Appendix A.1, "Test Case 1": IKM, salt, info, OKM (Hash = SHA-256, L = 42).
const KAT: HkdfKat = HkdfKat {
    ikm: [
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, //
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, //
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    ],
    salt: [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, //
        0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ],
    info: [
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, //
        0xf8, 0xf9,
    ],
    okm: [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, //
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a, //
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, //
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf, //
        0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, //
        0x58, 0x65,
    ],
};

/// Runs the HKDF self-test: HKDF-SHA-256 extract-and-expand of RFC 5869 Test Case 1 against its
/// compiled-in output. If it has not run when the first HKDF over SHA-2 or SHA-3 derives, that
/// derivation runs it, and goes ahead only if it passes; after a failure every such derivation
/// returns `KDFError::SelfTestNotPassed` (`MACError::SelfTestNotPassed` from the extract-only
/// calls). It may be run again at any time; once it has passed, HKDF stays available while it
/// runs again.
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
/// A call made while another thread is running the HKDF self-test waits for that run and reports
/// its result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::key_material::{KeyMaterial, KeyType};
/// use bouncycastle_core::traits::KDF;
/// use bouncycastle_digest::hkdf::{HKDF_SHA256, self_test, self_test_status};
///
/// self_test().expect("the HKDF self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
///
/// let ikm = KeyMaterial::<32>::from_bytes_as_type(&[0x42; 32], KeyType::CryptographicRandom)
///     .expect("32 bytes of keying material");
/// let key = HKDF_SHA256::new().derive_key::<32>(&ikm, b"context").expect("HKDF is available");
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

/// Where the HKDF self-test stands. An HKDF over SHA-2 or SHA-3 derives only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only HKDF.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every derivation of a gated HKDF passes through: `with_salt`, the extract, the
/// expand and the `KDF` derivations. It admits only in `Passed`. On first use (`NotRun`) it runs
/// the HKDF self-test itself, and while another thread's first run is in progress (`Running`) it
/// waits for that run; either way it then admits or refuses on the result. `Failed`, and the
/// module error state, refuse without running anything. The refusal is the status, for the
/// caller to wrap in its own error type.
///
/// The KAT's HKDF is over [`KatSHA256`], which is not gated, so the run this starts never
/// re-enters the gate.
pub(crate) fn require_passed() -> Result<(), SelfTestStatus> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again. So does the HMAC gate, which every derivation passes next.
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

/// HMAC-SHA-256's parameters, over the ungated SHA-256, for the KAT's HKDF only. `FIPS_GATED`
/// keeps its default, false, so neither the HKDF gate nor the HMAC gate applies to it.
impl HMACParams for KatSHA256 {
    type MACKey = KeyMaterial<{ <SHA256 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = SHA256::HMAC_ALG_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SHA256::HMAC_MAX_SECURITY_STRENGTH;
    const HMAC_OID: &'static [u32] = SHA256::HMAC_OID;
    const HMAC_OID_DER: &'static [u8] = SHA256::HMAC_OID_DER;
    /// The self-test's own hash passes no gate: not the module-wide one either, which, in a
    /// program built with `--cfg bouncycastle_fips_integrity`, would wait on the integrity test
    /// that runs over this hash.
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Ok(())
    }
}

impl HKDFParams for KatSHA256 {
    const HKDF_ALG_NAME: &'static str = SHA256::HKDF_ALG_NAME;
}

/// [`self_test`]'s known-answer test over the given answers: whether HKDF-SHA-256 of `kat.ikm`
/// under `kat.salt` and `kat.info` is `kat.okm`. Separate from the run so that the unit tests can
/// check that a wrong answer fails without putting the test process in the error state.
fn kat_matches(kat: &HkdfKat) -> bool {
    // The salt keys the extract step's HMAC, and the IKM is the keying material; their types
    // decide only how the output is labelled, not its bytes. Neither call can fail on these
    // inputs, but a failure would be a failed self-test.
    let Ok(salt) = KeyMaterial::<13>::from_bytes_as_type(&kat.salt, KeyType::MACKey) else {
        return false;
    };
    let Ok(ikm) = KeyMaterial::<22>::from_bytes_as_type(&kat.ikm, KeyType::CryptographicRandom)
    else {
        return false;
    };
    let mut okm = KeyMaterial::<42>::new();
    HKDF::<KatSHA256>::extract_and_expand_out(&salt, &ikm, &kat.info, kat.okm.len(), &mut okm)
        == Ok(kat.okm.len())
        && okm.ref_to_bytes() == kat.okm
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate. The status, the gate and the error state are
// tested by the `hkdf_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    // Each byte of the IKM, the salt, the info and the OKM matters, so no byte of the vector is
    // dead weight.
    #[test]
    fn every_changed_byte_fails() {
        let len = KAT.ikm.len() + KAT.salt.len() + KAT.info.len() + KAT.okm.len();
        for i in 0..len {
            let mut bad = KAT;
            let fields: [&mut [u8]; 4] = [&mut bad.ikm, &mut bad.salt, &mut bad.info, &mut bad.okm];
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
