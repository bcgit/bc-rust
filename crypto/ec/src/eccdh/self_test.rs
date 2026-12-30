//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for the ECC CDH primitive, the status
//! that gates the module's ECC CDH services on it, and the pair-wise consistency test on every
//! key pair they generate. Only compiled with the `fips` cargo feature.
//!
//! The requirements are in the `bouncycastle-fips` crate docs ("Requirements"); this module
//! implements the ECC CDH one and nothing else. FIPS 140-3 IG 10.3.A Resolution 11 refers the
//! CASTs of key agreement to IG D.F, which asks of the shared secret computation: "For the ECC
//! Diffie-Hellman CAST, it is sufficient to choose any NIST-recommended curve supported by one the
//! module's ECC-based key shared secret computation schemes, select any point Q in the subgroup of
//! size n of points on that curve and verify the correct computation of the x-coordinate of point
//! P = hdQ, with 2 <= d <= n-2". One curve, P-256, the smallest in the module, covers every curve.
//! The KDFs the agreements can run over `Z` have self-tests of their own.
//!
//! # Known-answer vector
//!
//! Compiled in as constants ([`KAT`]); no file is read. Copied from, and checked against, the NIST
//! CAVP ECC CDH primitive test vectors (`ecccdhtestvectors.zip`, CAVS 14.1),
//! `KAS_ECC_CDH_PrimitiveTest.txt`, `[P-256]`, `COUNT = 0`: `QCAVSx`, `QCAVSy`, `dIUT` and
//! `ZIUT`.
//!
//! # How the KAT reaches ECC CDH before it is available
//!
//! The KAT decodes the peer key through the full public-key validation an application's key goes
//! through, and computes `Z` with the crate-private primitive every agreement worker calls, so it
//! needs no worker, and none can exist before the self-test has passed. Decoding is not gated.
//!
//! # The status and the gate
//!
//! [`STATUS`] is private to this module: only [`self_test`] can move it to `Passed`, and only by
//! producing the known answer. A failure, of the self-test or of a pair-wise consistency test,
//! puts the whole module in the error state through `bouncycastle_core::fips::enter_error_state`,
//! for the life of the process.
//!
//! ECC CDH is in the module over every curve whose `Curve::FIPS_ECC_CDH` is set ([`gated`]): the
//! NIST and Brainpool curves, not secp256k1 or the SM2 curve. On those, key generation, the public key and
//! agreement creation go through [`require_passed`], and agreement workers that exist stop in the
//! error state. On secp256k1 and the SM2 curve the same calls go through the module-wide gate
//! instead (`bouncycastle_digest::integrity::module_gate`), and run no self-test. The DHKEM over P-256, P-384 and P-521 goes through the same gate: its
//! Diffie-Hellman steps, its public keys and its key generation, whose pairs pass the pair-wise
//! consistency test below.
//!
//! # The pair-wise consistency test
//!
//! IG 10.3.A Additional Comment 1: "a pairwise consistency test (PCT) shall be conducted for every
//! generated public and private key pair for the applicable approved algorithm", at minimum "the
//! PCT that is required by the underlying algorithm standard (e.g., SP 800-56Arev3 Section
//! 5.6.2.1.4 option 'b' ...)". That option, for an ECC key pair `(d, Q)`: "Use the private key,
//! d, along with the generator G and other domain parameters associated with the key pair, to
//! compute dG ... Compare the result to the public key, Q. If dG is not equal to Q, then the
//! pair-wise consistency test fails." Key generation computes `Q` with the fixed-base comb; the
//! test recomputes `dG` with the variable-base multiplier the agreement uses
//! ([`pairwise_consistency_test`]), so a fault in either shows.

use bouncycastle_core::errors::KeyAgreementError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    opaque,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_utils::stack_wipe::in_wiped_frame_scaled;

use crate::P256;
use crate::curve::{AGREE_STACK_FIXED, AGREE_STACK_PER_LIMB, Curve, JacobianPoint};
use crate::eccdh::eccdh::agree_out;
use crate::eccdh::keys::{ECCDHPrivateKey, ECCDHPublicKey};

/// The ECC CDH self-test status. Only [`self_test`] runs it, so only the ECC CDH KAT can make it
/// `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::ECC_CDH);

/// The own private key, the peer's public key and the shared secret they give.
#[derive(Clone, Copy)]
struct Kat {
    d: [u8; 32],
    qx: [u8; 32],
    qy: [u8; 32],
    z: [u8; 32],
}

/// CAVP `KAS_ECC_CDH_PrimitiveTest.txt`, `[P-256]`, `COUNT = 0`: `dIUT`, `QCAVSx`, `QCAVSy`,
/// `ZIUT`.
const KAT: Kat = Kat {
    d: [
        0x7d, 0x7d, 0xc5, 0xf7, 0x1e, 0xb2, 0x9d, 0xda, //
        0xf8, 0x0d, 0x62, 0x14, 0x63, 0x2e, 0xea, 0xe0, //
        0x3d, 0x90, 0x58, 0xaf, 0x1f, 0xb6, 0xd2, 0x2e, //
        0xd8, 0x0b, 0xad, 0xb6, 0x2b, 0xc1, 0xa5, 0x34,
    ],
    qx: [
        0x70, 0x0c, 0x48, 0xf7, 0x7f, 0x56, 0x58, 0x4c, //
        0x5c, 0xc6, 0x32, 0xca, 0x65, 0x64, 0x0d, 0xb9, //
        0x1b, 0x6b, 0xac, 0xce, 0x3a, 0x4d, 0xf6, 0xb4, //
        0x2c, 0xe7, 0xcc, 0x83, 0x88, 0x33, 0xd2, 0x87,
    ],
    qy: [
        0xdb, 0x71, 0xe5, 0x09, 0xe3, 0xfd, 0x9b, 0x06, //
        0x0d, 0xdb, 0x20, 0xba, 0x5c, 0x51, 0xdc, 0xc5, //
        0x94, 0x8d, 0x46, 0xfb, 0xf6, 0x40, 0xdf, 0xe0, //
        0x44, 0x17, 0x82, 0xca, 0xb8, 0x5f, 0xa4, 0xac,
    ],
    z: [
        0x46, 0xfc, 0x62, 0x10, 0x64, 0x20, 0xff, 0x01, //
        0x2e, 0x54, 0xa4, 0x34, 0xfb, 0xdd, 0x2d, 0x25, //
        0xcc, 0xc5, 0x85, 0x20, 0x60, 0x56, 0x1e, 0x68, //
        0x04, 0x0d, 0xd7, 0x77, 0x89, 0x97, 0xbd, 0x7b,
    ],
};

/// Runs the ECC CDH self-test: the P-256 primitive against a compiled-in known answer. If it has
/// not run when ECC CDH is first used in the module, that use runs it. It may be run again at any
/// time; once it has passed, ECC CDH stays available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * [`SelfTestError::KnownAnswerMismatch`] if the shared secret differs. The module is then in
///   the error state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the
///   program restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running the ECC CDH self-test waits for that run and
/// reports its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs: the primitive stops,
/// as every agreement worker does; the status is `Failed` either way.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_ec::eccdh::{self_test, self_test_status};
///
/// self_test().expect("the ECC CDH self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    // The software integrity test passes before any other algorithm is offered, and this
    // algorithm's gate admits only once this self-test has passed. In the error state the
    // cell refuses by itself, naming this algorithm.
    #[cfg(bouncycastle_fips_integrity)]
    if bouncycastle_core::fips::error_state().is_none() {
        bouncycastle_digest::integrity::require_passed()?;
    }
    STATUS.run(|| kat_matches(opaque(&KAT)))
}

/// Where the ECC CDH self-test stands. ECC CDH in the module can be used only in
/// [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while it runs.
/// [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only ECC CDH.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// Whether ECC CDH over `C` is in the module, and so gated: `Curve::FIPS_ECC_CDH`, set for the
/// curves SP 800-56A Rev. 3 Appendix D approves and those FIPS 140-3 IG C.A allows for key
/// agreement.
pub(crate) const fn gated<C: Curve>() -> bool {
    C::FIPS_ECC_CDH
}

/// The gate of every ECC CDH service of the module (key generation, the public key, agreement
/// creation, raw and with every KDF). It admits only in `Passed`. On first use (`NotRun`) it runs
/// the self-test itself, and while another thread's first run is in progress (`Running`) it
/// waits for that run; either way it then admits or refuses on the result. `Failed`, and the
/// module error state, refuse without running anything. The KAT does not come through here, so
/// the run this starts never re-enters it.
pub(crate) fn require_passed() -> Result<(), KeyAgreementError> {
    match STATUS.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => bouncycastle_digest::integrity::module_gate()
            .map_err(KeyAgreementError::SelfTestNotPassed),
        SelfTestStatus::NotRun | SelfTestStatus::Running => match self_test() {
            // It has passed now: the module-wide gate, as in `Passed`.
            Ok(()) => bouncycastle_digest::integrity::module_gate()
                .map_err(KeyAgreementError::SelfTestNotPassed),
            // `Failed`, or `NotRun` in a validated build with no start-up call yet.
            Err(e) => Err(KeyAgreementError::SelfTestNotPassed(e.status())),
        },
        SelfTestStatus::Failed => Err(KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed)),
    }
}

/// SP 800-56A Rev. 3 Section 5.6.2.1.4 method b on a key pair key generation has just made: `Ok`
/// if `dG`, computed with the variable-base multiplier, is `pk`. Otherwise the module enters the
/// error state, naming ECC CDH, and the pair must not be used.
pub(crate) fn pairwise_consistency_test<C: Curve>(
    sk: &ECCDHPrivateKey<C>,
    pk: &ECCDHPublicKey<C>,
) -> Result<(), KeyAgreementError> {
    // In a frame whose stack is overwritten afterwards, as the agreement's: the multiplier's
    // intermediates depend on d. The product is the public key, so its affine form may branch.
    let consistent =
        in_wiped_frame_scaled::<C::Limbs, AGREE_STACK_PER_LIMB, AGREE_STACK_FIXED, _>(|| {
            let mut dg = C::multiply_point(sk.scalar(), &C::base_point());
            let consistent = dg.to_affine() == Some((pk.x, pk.y));
            dg.zeroize();
            consistent
        });
    if consistent {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::ECC_CDH);
        Err(KeyAgreementError::ConsistencyCheckFailed)
    }
}

/// [`self_test`]'s known-answer test over the given answer: SP 800-56A Rev. 3 Section 5.7.1.2,
/// `Z` from `kat.d` and the uncompressed peer key `04 || qx || qy` is `kat.z`. Separate from the
/// run so that the unit tests can check that a wrong answer fails without putting the test process
/// in the error state.
fn kat_matches(kat: &Kat) -> bool {
    let mut encoded = [0x04u8; 65];
    encoded[1..33].copy_from_slice(&kat.qx);
    encoded[33..].copy_from_slice(&kat.qy);
    let Ok(peer) = ECCDHPublicKey::<P256>::from_bytes(&encoded) else {
        return false;
    };
    let Ok(sk) = ECCDHPrivateKey::<P256>::from_bytes(&kat.d) else {
        return false;
    };
    let mut z = KeyMaterial::<32>::new();
    agree_out::<P256, 32>(&sk, &peer, &mut z).is_ok() && z.ref_to_bytes() == kat.z
}

// None of these tests touches STATUS or the module error state, which are process-global and
// shared with every other unit test of the crate, except in a child process: a failed pair-wise
// consistency test enters the error state, and only the crate can hand key generation's last
// step a pair that does not belong together, so the last test re-runs this test binary for the
// `#[ignore]`d one after it. The status, the gates and the error state are otherwise tested by the
// `eccdh_fips_*` integration tests, one binary per scenario.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::dhkem::DHKEMParams;
    use crate::eccdh::ECCDH;
    use crate::eccdh::keys::{accept_generated, keygen};
    use crate::{Bp512r1, P521};
    use bouncycastle_core::errors::KEMError;
    use bouncycastle_core::hazmat::FixedSeedRNG;
    use bouncycastle_core::security_strength::SecurityStrength;
    use std::string::String;

    #[test]
    fn the_known_answer_passes() {
        assert!(kat_matches(&KAT));
    }

    // Each byte of the vector matters, so no byte is dead weight.
    #[test]
    fn every_changed_byte_fails() {
        for i in 0..4 * 32 {
            let mut bad = KAT;
            let field = match i / 32 {
                0 => &mut bad.d,
                1 => &mut bad.qx,
                2 => &mut bad.qy,
                _ => &mut bad.z,
            };
            field[i % 32] ^= 1;
            assert!(!kat_matches(&bad), "byte {i}");
        }
    }

    // The pair-wise consistency test accepts a pair that belongs together and rejects one that
    // does not, on the smallest and the largest curves. Only the accepting half here: a rejection
    // enters the error state, so it is in the child test below.
    #[test]
    fn the_consistency_check_accepts_a_pair() {
        let sk = ECCDHPrivateKey::<P256>::from_bytes(&KAT.d).unwrap();
        assert_eq!(pairwise_consistency_test(&sk, &sk.pub_key_ungated().unwrap()), Ok(()));
        let sk = ECCDHPrivateKey::<P521>::from_bytes(&[1u8; 66]).unwrap();
        assert_eq!(pairwise_consistency_test(&sk, &sk.pub_key_ungated().unwrap()), Ok(()));
        let sk = ECCDHPrivateKey::<Bp512r1>::from_bytes(&[1u8; 64]).unwrap();
        assert_eq!(pairwise_consistency_test(&sk, &sk.pub_key_ungated().unwrap()), Ok(()));
    }

    // The DHKEM's check of a pair `derive_key_pair` derived is the same test: it accepts a pair
    // that belongs together; the refusal is in the child test below.
    #[test]
    fn the_derived_pair_check_accepts_a_pair() {
        let mut sk = ECCDHPrivateKey::<P256>::from_bytes(&KAT.d).unwrap();
        let pk = sk.pub_key_ungated().unwrap();
        assert_eq!(
            <ECCDH<P256> as DHKEMParams<65, 32, 32>>::accept_derived_pair(&pk, &mut sk),
            Ok(())
        );
        assert!(sk == ECCDHPrivateKey::from_bytes(&KAT.d).unwrap(), "the key is kept");
    }

    #[test]
    fn a_failed_pct_in_key_generation_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "eccdh::self_test::tests::child_a_failed_pct_enters_the_error_state",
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
        let mut rng = FixedSeedRNG::new([0x5a; 64]);
        rng.set_security_strength(SecurityStrength::_256bit);
        let (pk, _) = keygen::<P256>(&mut rng).unwrap();
        // Key generation's last step, handed the new public key with another key's scalar.
        let mut other = ECCDHPrivateKey::<P256>::from_bytes(&KAT.d).unwrap();
        assert_eq!(
            accept_generated(&mut other, &pk),
            Err(KeyAgreementError::ConsistencyCheckFailed)
        );
        assert!(other == ECCDHPrivateKey::zeroized(), "the refused key is zeroized");
        assert_eq!(bouncycastle_core::fips::error_state(), Some(SelfTestedAlgorithm::ECC_CDH));
        assert_eq!(self_test_status(), SelfTestStatus::Failed);
        assert_eq!(
            keygen::<P256>(&mut rng).err(),
            Some(KeyAgreementError::SelfTestNotPassed(SelfTestStatus::Failed))
        );
    }

    #[test]
    fn a_failed_pct_of_a_derived_pair_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "eccdh::self_test::tests::child_a_failed_pct_of_a_derived_pair_enters_the_error_state",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("1 passed"), "{stdout}");
    }

    /// Run by [`a_failed_pct_of_a_derived_pair_enters_the_error_state`] in a process of its own.
    #[test]
    #[ignore = "enters the process-wide error state; run in its own process by the test above"]
    fn child_a_failed_pct_of_a_derived_pair_enters_the_error_state() {
        let pk =
            ECCDHPrivateKey::<P256>::from_bytes(&[1u8; 32]).unwrap().pub_key_ungated().unwrap();
        // The DHKEM's check of a derived pair, handed a public key with another key's scalar.
        let mut other = ECCDHPrivateKey::<P256>::from_bytes(&KAT.d).unwrap();
        assert!(matches!(
            <ECCDH<P256> as DHKEMParams<65, 32, 32>>::accept_derived_pair(&pk, &mut other),
            Err(KEMError::ConsistencyCheckFailed(_))
        ));
        assert!(other == ECCDHPrivateKey::zeroized(), "the refused key is zeroized");
        assert_eq!(bouncycastle_core::fips::error_state(), Some(SelfTestedAlgorithm::ECC_CDH));
    }
}
