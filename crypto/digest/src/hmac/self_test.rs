//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for HMAC, and the status that gates
//! every approved HMAC key on it. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the HMAC one and nothing else. FIPS 140-3 IG 10.3.A Resolution 4: "if the module
//! implements a HMAC function (FIPS 198-1), a CAST for HMAC is required and shall be performed
//! with the HMAC function using at least one of the implemented underlying SHA-1, SHA-2, or SHA-3
//! algorithms". SHA-512 is the one picked because HMAC-SHA-512 is also the
//! algorithm of the software integrity test, which must first pass its algorithm's self-test.
//! The one CAST gates the HMAC over SHA-1 and every SHA-2 and SHA-3 hash
//! (`HMACParams::FIPS_GATED`).
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, RFC 4231
//! (<https://www.rfc-editor.org/rfc/rfc4231.txt>), Section 4.2 "Test Case 1": Key, Data and
//! HMAC-SHA-512. The 160-bit key is not below 112 bits, under which FIPS 140-3 IG C.M ("Legacy
//! Algorithms") lists HMAC as legacy, verification only.
//!
//! # How the KAT reaches HMAC before HMAC is available
//!
//! The KAT drives the same key API an application would (`FromAnyKeyMaterial`,
//! `MACGenerationKey`, `MACGenerator`) and the same HMAC code, but over [`KatSHA512`], the
//! SHA-2 self-test's ungated SHA-512, whose `HMACParams` leave `FIPS_GATED` false. So neither
//! the HMAC gate nor the SHA-512 gate is in its way: no key of the public types exists before the
//! self-test has passed, and the module entering the error state mid-run fails the KAT's answer
//! rather than panicking out of it. Since the KAT runs SHA-512 too, it self-tests SHA-512 as part
//! of HMAC (IG 10.3.A GeneralNote3), whether or not SHA-512's own CAST has run.
//!
//! # The status
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answer. A failure puts the whole module in the error state through
//! `bouncycastle_core::fips::enter_error_state`, which every self-tested algorithm's gate reads,
//! for the life of the process.
//!
//! Gated HMAC keys can be created only while the status reads `Passed` ([`require_passed`]). The
//! first key asked for before any run starts the self-test itself, so the CAST still runs before
//! the first use of HMAC, and a key asked for during the first run waits for it. A re-run reads
//! `Passed` while it runs (IG 10.3.E Resolution 5), so keys stay available through one.

use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, opaque,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{HashAlgParams, MACGenerator};

use crate::hmac::{HMACKey, HMACParams};
use crate::sha2::{KatSHA512, SHA512};

/// The HMAC self-test status. Only [`self_test`] runs it, so only the HMAC KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::HMAC);

/// A key, a message and its MAC.
#[derive(Clone, Copy)]
struct HmacKat {
    key: [u8; 20],
    data: [u8; 8],
    mac: [u8; 64],
}

/// RFC 4231 Section 4.2, "Test Case 1": Key, Data ("Hi There"), HMAC-SHA-512.
const KAT: HmacKat = HmacKat {
    key: [0x0b; 20],
    data: *b"Hi There",
    mac: [
        0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d, //
        0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0, //
        0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78, //
        0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde, //
        0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02, //
        0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4, //
        0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70, //
        0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54,
    ],
};

/// Runs the HMAC self-test: HMAC-SHA-512 of RFC 4231 Test Case 1 against its compiled-in MAC.
/// If it has not run when the first key of an HMAC over SHA-1, SHA-2 or SHA-3 is made, the key
/// constructor runs it, and makes the key only if it passes; after a failure those key
/// constructors return `MACError::SelfTestNotPassed`. It may be run again at any time; once
/// it has passed, keys stay available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if the MAC differs. The module is then in the error
///   state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the HMAC self-test waits for that run and reports
/// its result.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
/// use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
/// use bouncycastle_digest::hmac::{HMACKey, self_test, self_test_status};
/// use bouncycastle_digest::sha2::SHA256;
///
/// self_test().expect("the HMAC self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
///
/// let material = KeyMaterial256::from_bytes_as_type(&[0x42; 32], KeyType::MACKey)
///     .expect("a 32-byte MAC key");
/// let key = HMACKey::<SHA256>::from_key_material_allow_weak(&material)
///     .expect("HMAC is available");
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    STATUS.run(|| kat_matches(opaque(&KAT)))
}

/// Where the HMAC self-test stands. Keys of an HMAC over SHA-1, SHA-2 or SHA-3 can be created only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only HMAC.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate every key of a gated HMAC passes through (`HMACKey::checked_in_own_frame`, which
/// every key constructor and HKDF's extract call). It admits a key only in `Passed`, and, in a
/// program built with `--cfg bouncycastle_fips_integrity`, only once the software integrity test
/// has passed too (`crate::integrity`). On first use
/// (`NotRun`) it runs the HMAC self-test itself, and while another thread's first run is in
/// progress (`Running`) it waits for that run; either way it then admits or refuses on the
/// result. `Failed`, and the module error state, refuse without running anything.
///
/// The KAT's key is over [`KatSHA512`], which is not gated, so the run this starts never
/// re-enters the gate.
pub(crate) fn require_passed() -> Result<(), SelfTestStatus> {
    match STATUS.get() {
        SelfTestStatus::Passed => {}
        SelfTestStatus::NotRun | SelfTestStatus::Running => {
            // `Failed`: the run failed, or the module entered the error state meanwhile.
            self_test().map_err(|_| STATUS.get())?
        }
        SelfTestStatus::Failed => return Err(SelfTestStatus::Failed),
    }
    // The software integrity test is built on HMAC-SHA-512, so it cannot run before the HMAC
    // self-test; it gates the keys here instead, after it. Its key is over the ungated SHA-512,
    // so its run does not come back through here.
    #[cfg(bouncycastle_fips_integrity)]
    crate::integrity::require_passed().map_err(|e| e.status())?;
    Ok(())
}

/// HMAC-SHA-512's parameters, over the ungated SHA-512, for the KAT's key only. `FIPS_GATED`
/// keeps its default, false, so the key skips the HMAC gate.
impl HMACParams for KatSHA512 {
    type MACKey = KeyMaterial<{ <SHA512 as HashAlgParams>::OUTPUT_LEN }>;
    const HMAC_ALG_NAME: &'static str = SHA512::HMAC_ALG_NAME;
    const HMAC_MAX_SECURITY_STRENGTH: SecurityStrength = SHA512::HMAC_MAX_SECURITY_STRENGTH;
    const HMAC_OID: &'static [u32] = SHA512::HMAC_OID;
    const HMAC_OID_DER: &'static [u8] = SHA512::HMAC_OID_DER;
    /// The self-test's own hash passes no gate: not the module-wide one either, which, in a
    /// program built with `--cfg bouncycastle_fips_integrity`, would wait on the integrity test
    /// that runs over this hash.
    fn fips_hash_gate(_: crate::fips_gate::HashGateToken) -> Result<(), SelfTestStatus> {
        Ok(())
    }
}

/// [`self_test`]'s known-answer test over the given answers: whether HMAC-SHA-512 of `kat.data`
/// under `kat.key` is `kat.mac`. Separate from the run so that the unit tests can check that a
/// wrong answer fails without putting the test process in the error state.
fn kat_matches(kat: &HmacKat) -> bool {
    // The RFC's 20-byte key carries less strength than HMAC-SHA-512 claims, so the strength check
    // is skipped; the key type is still checked. Neither call can fail on these inputs, but a
    // failure would be a failed self-test.
    let Ok(material) = KeyMaterial::<64>::from_bytes_as_type(&kat.key, KeyType::MACKey) else {
        return false;
    };
    let Ok(key) = HMACKey::<KatSHA512>::from_key_material_allow_weak(&material) else {
        return false;
    };
    let mut generator = key.create_generator();
    generator.do_update(&kat.data);
    let mut mac = [0u8; 64];
    generator.do_final_out(&mut mac) == mac.len() && mac == kat.mac
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate. The status, the gate and the error state are
// tested by the `hmac_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    // Each byte of the key, the data and the MAC matters, so no byte of the vector is dead weight.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..KAT.key.len() + KAT.data.len() + KAT.mac.len() {
            let mut bad = KAT;
            if i < bad.key.len() {
                bad.key[i] ^= 1;
            } else if i < bad.key.len() + bad.data.len() {
                bad.data[i - bad.key.len()] ^= 1;
            } else {
                bad.mac[i - bad.key.len() - bad.data.len()] ^= 1;
            }
            assert!(!kat_matches(&bad), "byte {i}");
        }
    }
}
