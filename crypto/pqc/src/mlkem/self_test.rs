//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for this implementation of ML-KEM,
//! the status that gates its services on it, and the pair-wise consistency test on every key
//! pair it generates. Only compiled with the `fips` cargo feature.
//!
//! The requirements are quoted in the `bouncycastle-fips` crate docs ("Requirements"); this
//! module implements the ML-KEM ones for `pqc::mlkem` and nothing else. `pqc::mlkem_lowmemory`
//! is a second implementation of the algorithm and has a self-test and a status of its own (IG
//! 10.3.A GeneralNote1). Resolution 14 asks for a CAST of key generation, of encapsulation and
//! of decapsulation, each through FIPS 203's external or internal algorithm; the internal ones
//! are used here (Algorithms 16, 17 and 18), on ML-KEM-512, one of the parameter sets Note22
//! allows, and the one with the smallest keys, the least stack and the shortest run. The
//! decapsulation CAST runs a ciphertext that is accepted and one that is implicitly rejected
//! (Note21).
//!
//! # Known-answer vectors
//!
//! Compiled in as constants, and shared with the other implementation's self-test:
//! `mlkem_common::self_test_kat` gives the NIST ACVP record of each. No file is read.
//!
//! # How the KAT reaches ML-KEM before it is available
//!
//! It calls the functions every key generation, encapsulation and decapsulation of the module
//! goes through (`MLKEMPrivateKey::fill`, `encaps_internal_out`, `decaps_internal_out`), which
//! are below the gates, with the keys decoded by the decoders `from_bytes` runs. Those hash
//! with SHA-3 and SHAKE from `bouncycastle-digest`, through that crate's public, gated types,
//! which this crate cannot bypass; so [`self_test`] runs the SHA-3 self-test first if it has
//! not passed, and reports its failure as SHA-3's. If another thread puts the module in the
//! error state while the KAT runs, the KAT's next hash panics; the status is `Failed` either
//! way.
//!
//! # The pair-wise consistency test
//!
//! IG 10.3.A Additional Comment 1: "applying the encapsulation key ek to encapsulate a shared
//! secret K leading to ciphertext c, and then applying decapsulation key dk to retrieve the
//! same shared secret K". [`pairwise_consistency_test`] does that with Algorithms 17 and 18
//! over a fixed 𝑚, under key generation's stack wipe, before key generation returns the pair.

#![allow(non_snake_case)]

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    opaque,
};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;

use crate::mlkem::mlkem::{MLKEM, MLKEM_SS_LEN};
use crate::mlkem::mlkem_keys::{
    MLKEMPrivateKey, MLKEMPrivateKeyExpanded, MLKEMPrivateKeyInternalTrait, MLKEMPublicKey,
    MLKEMPublicKeyExpanded, MLKEMPublicKeyInternalTrait,
};
use crate::mlkem::params::{CiphertextLen, MLKEM512Params, MLKEMParams};
use crate::mlkem_common::self_test_gate;
use crate::mlkem_common::self_test_kat::{CT_LEN, DK_LEN, Kat};

/// The status of this implementation's ML-KEM self-test. Only [`self_test`] runs it, so only
/// this KAT can make it `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::MLKEM);

/// The answers [`self_test`] runs against: the known ones, except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="mlkem"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the
/// encapsulation's shared secret is wrong, so that the self-test fails as it would on a fault in
/// the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "mlkem"))]
static SELF_TEST_KAT: &Kat = &crate::mlkem_common::self_test_kat::SELF_TEST_KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "mlkem")]
static SELF_TEST_KAT: &Kat = &{
    let mut kat = crate::mlkem_common::self_test_kat::KAT;
    kat.encaps_k[0] ^= 0x01;
    kat
};

/// Runs this implementation's ML-KEM self-test: key generation, encapsulation, and the
/// decapsulation of a ciphertext that is accepted and of one that is implicitly rejected, on
/// ML-KEM-512, each against a compiled-in known answer, after the SHA-3 self-test if that has
/// not passed. If it has not run when ML-KEM is first used through this module, that use runs
/// it. It may be run again at any time; once it has passed, ML-KEM stays available while it runs
/// again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-3 self-test's error, naming that algorithm, if it had not passed and fails now.
///   The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if a key, a ciphertext or a shared secret differs.
///   The module is then in the error state, and every self-tested algorithm in
///   [`SelfTestStatus::Failed`], until the program restarts.
/// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running anything, if
///   the module is already in the error state, whichever algorithm's failure entered it.
///
/// A call made while another thread is running this self-test waits for that run and reports
/// its result.
///
/// # Panics
/// If another thread puts the module in the error state while the KAT runs; see the module docs.
///
/// # Usage Examples
///
/// ```
/// use bouncycastle_core::fips::SelfTestStatus;
/// use bouncycastle_pqc::mlkem::{self_test, self_test_status};
///
/// self_test().expect("the ML-KEM self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    self_test_gate::run_self_test(&STATUS, || kat_matches(opaque(SELF_TEST_KAT)))
}

/// Where this implementation's ML-KEM self-test stands. ML-KEM through this module can be used
/// only in [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while
/// it runs. [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only
/// ML-KEM.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate of every ML-KEM service of this module (key generation, encapsulation and
/// decapsulation, the making of a worker, the decoding of a private key and the expanding of a
/// key), on every parameter set. The KAT does not come through here, so the run this starts
/// never re-enters it.
#[inline(always)]
pub(in crate::mlkem) fn require_passed() -> Result<(), KEMError> {
    self_test_gate::require_passed(&STATUS, self_test)
}

/// [`require_passed`] for a function that returns no `Result`.
///
/// # Panics
/// If the gate refuses, saying why.
#[inline(always)]
pub(in crate::mlkem) fn assert_passed() {
    if let Err(e) = require_passed() {
        self_test_gate::refuse(SERVICE, e)
    }
}

/// The name of the service in a panic.
const SERVICE: &str = "ML-KEM";

/// What a private key's decoder, which returns a message and no status, reports when the gate
/// refuses.
pub(in crate::mlkem) const NOT_OPERATIONAL: &str = "ML-KEM cannot be used: its FIPS 140-3 \
     self-test has not passed, the module is in the error state, or its pre-operational \
     self-tests have not passed";

/// The gate a private key passes before it or its seed is written out: the module-wide one,
/// and not the ML-KEM self-test, since writing out what the key holds runs no ML-KEM. A
/// plaintext private key is data output (AS03.07, quoted in the `bouncycastle-fips` crate
/// docs).
///
/// # Panics
/// If the gate refuses.
#[inline(always)]
pub(in crate::mlkem) fn assert_encodable() {
    bouncycastle_digest::integrity::require_module_gate(SERVICE);
}

/// The pair-wise consistency test on a key pair key generation has just made, `sk` and the
/// encapsulation key it holds, which is the one key generation hands out: `Ok` if a shared
/// secret encapsulated to the one is the shared secret the other decapsulates. Otherwise the
/// module enters the error state, naming ML-KEM, and the pair must not be used.
pub(in crate::mlkem) fn pairwise_consistency_test<P: MLKEMParams>(
    sk: &MLKEMPrivateKey<P>,
) -> Result<(), KEMError> {
    #[cfg(test)]
    tests::PCT_RUNS.with(|runs| runs.set(runs.get() + 1));
    if P::encaps_decaps_agree(sk) {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::MLKEM);
        Err(self_test_gate::PCT_FAILED)
    }
}

/// Key generation's last step: the pair-wise consistency test on the key it made. On a failure
/// the key is zeroized, the encapsulation key it holds with it, so that the pair is never the
/// caller's.
pub(in crate::mlkem) fn accept_generated<P: MLKEMParams>(
    sk: &mut MLKEMPrivateKey<P>,
) -> Result<(), KEMError> {
    let tested = pairwise_consistency_test(sk);
    if tested.is_err() {
        sk.clear();
    }
    tested
}

/// Whether the shared secret of a ciphertext encapsulated to `sk`'s encapsulation key
/// (Algorithm 17, with [`self_test_gate::PCT_M`]) is the one `sk` decapsulates (Algorithm 18):
/// what [`MLKEMParams::encaps_decaps_agree`] runs with the ciphertext length of its parameter
/// set. It has no stack wipe of its own: it runs under key generation's, whose size covers it
/// (decapsulation's intermediates depend on 𝐬̂, and the ciphertext and the two shared secrets
/// on the key pair).
pub(in crate::mlkem) fn encaps_decaps_agree<P, const CT_LEN: usize>(sk: &MLKEMPrivateKey<P>) -> bool
where
    P: MLKEMParams + CiphertextLen<CT_LEN>,
{
    let mut ct = Secret::<[u8; CT_LEN]>::new();
    let mut K = Secret::<[u8; MLKEM_SS_LEN]>::new();
    let mut K_prime = Secret::<[u8; MLKEM_SS_LEN]>::new();
    pct_encaps::<P, CT_LEN>(sk, &mut ct, &mut K);
    MLKEM::<P>::decaps_internal_out(sk, &ct, &mut K_prime);
    ct_eq_bytes(&*K, &*K_prime)
}

/// The encapsulation of [`encaps_decaps_agree`].
// Never inlined, as `decaps_internal_out` is not: the two frames then follow one another, and
// key generation's wipe is sized for the deeper and not for their sum.
#[inline(never)]
fn pct_encaps<P, const CT_LEN: usize>(
    sk: &MLKEMPrivateKey<P>,
    ct: &mut [u8; CT_LEN],
    K: &mut [u8; MLKEM_SS_LEN],
) where
    P: MLKEMParams + CiphertextLen<CT_LEN>,
{
    MLKEM::<P>::encaps_internal_out(sk.ek(), &self_test_gate::PCT_M, ct, K);
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    keygen_matches(kat) && encaps_matches(kat) && decaps_matches(kat)
}

/// FIPS 203, Algorithm 16 (ML-KEM.KeyGen_internal): the decapsulation key of (𝑑, 𝑧) is
/// `kat.keygen_dk`, which holds the encapsulation key.
// The three checks are never inlined, so that their frames follow one another and the
// self-test's stack is the deepest of them, not their sum.
#[inline(never)]
fn keygen_matches(kat: &Kat) -> bool {
    let mut seed = Secret::<[u8; 64]>::new();
    seed[..32].copy_from_slice(&kat.keygen_d);
    seed[32..].copy_from_slice(&kat.keygen_z);
    let Ok(seed) = KeyMaterial::<64>::from_bytes(&*seed) else {
        return false;
    };
    let mut sk = MLKEMPrivateKey::<MLKEM512Params>::zeroized();
    sk.fill(&seed);
    let mut dk = [0u8; DK_LEN];
    sk.sk_encode_out(&mut dk);
    dk == kat.keygen_dk
}

/// FIPS 203, Algorithm 17 (ML-KEM.Encaps_internal): 𝑚 encapsulated to `kat.encaps_ek` gives
/// `kat.encaps_c` and `kat.encaps_k`.
#[inline(never)]
fn encaps_matches(kat: &Kat) -> bool {
    let Ok(ek) = MLKEMPublicKey::<MLKEM512Params>::decode_from(&kat.encaps_ek) else {
        return false;
    };
    encapsulates(kat, &ek) && expanded_encaps_matches(kat, &ek)
}

/// [`encaps_matches`] with the expanded public key, whose stored 𝐀̂ Algorithm 17 then reads.
/// Its own frame, so that the expanded key is on the stack only while it is used; the same goes
/// for [`expanded_decaps_matches`].
#[inline(never)]
fn expanded_encaps_matches(kat: &Kat, ek: &MLKEMPublicKey<MLKEM512Params>) -> bool {
    encapsulates(kat, &MLKEMPublicKeyExpanded::expand(ek))
}

/// Whether 𝑚 encapsulated to `ek`, a form of `kat.encaps_ek`, gives the two answers.
fn encapsulates<EK: MLKEMPublicKeyInternalTrait<MLKEM512Params>>(kat: &Kat, ek: &EK) -> bool {
    let mut c = [0u8; CT_LEN];
    let mut K = [0u8; MLKEM_SS_LEN];
    MLKEM::<MLKEM512Params>::encaps_internal_out(ek, &kat.encaps_m, &mut c, &mut K);
    c == kat.encaps_c && K == kat.encaps_k
}

/// FIPS 203, Algorithm 18 (ML-KEM.Decaps_internal): `kat.decaps_dk` decapsulates
/// `kat.decaps_c`, which was made to it, to `kat.decaps_k`, and `kat.reject_c`, which was not,
/// to the implicit-rejection value `kat.reject_k`.
#[inline(never)]
fn decaps_matches(kat: &Kat) -> bool {
    let Ok(dk) = MLKEMPrivateKey::<MLKEM512Params>::sk_decode_from(&kat.decaps_dk) else {
        return false;
    };
    decapsulates(kat, &dk) && expanded_decaps_matches(kat, &dk)
}

/// [`decaps_matches`] with the expanded private key, whose stored 𝐀̂ Algorithm 18's
/// re-encryption then reads.
#[inline(never)]
fn expanded_decaps_matches(kat: &Kat, dk: &MLKEMPrivateKey<MLKEM512Params>) -> bool {
    decapsulates(kat, &MLKEMPrivateKeyExpanded::expand(dk))
}

/// Whether `dk`, a form of `kat.decaps_dk`, decapsulates the two ciphertexts to their answers.
fn decapsulates<DK: MLKEMPrivateKeyInternalTrait<MLKEM512Params>>(kat: &Kat, dk: &DK) -> bool {
    let mut K = [0u8; MLKEM_SS_LEN];
    MLKEM::<MLKEM512Params>::decaps_internal_out(dk, &kat.decaps_c, &mut K);
    let accepted = K == kat.decaps_k;
    MLKEM::<MLKEM512Params>::decaps_internal_out(dk, &kat.reject_c, &mut K);
    accepted && K == kat.reject_k
}

// None of these tests fails STATUS or enters the module error state, which are process-global and
// shared with every other unit test of the crate, except in a child process: a failed pair-wise
// consistency test enters the error state, and only the crate can hand key generation's last
// step a key that does not decapsulate what its encapsulation key encapsulates, so one test
// re-runs this test binary for the `#[ignore]`d one after it. The status, the gates and the
// error state are otherwise tested by the `mlkem_fips_*` integration tests, one binary per
// scenario.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::mlkem::mlkem::MLKEMTrait;
    use crate::mlkem::mlkem_keys::MLKEMPrivateKeyTrait;
    use crate::mlkem::params::{MLKEM768Params, MLKEM1024Params};
    use crate::mlkem_common::self_test_kat::{EK_LEN, KAT};
    use bouncycastle_core::fips::error_state;
    use bouncycastle_core::hazmat::{FixedSeedRNG, finish_token};
    use bouncycastle_core::key_material::{KeyMaterialTrait, KeyType};
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::traits::{
        Hash, KeyPairFromSeed, KeyPairGenerator, PrivateKey, XOFSqueezer,
    };
    use core::cell::Cell;
    use std::string::String;

    type P = MLKEM512Params;
    type Key = MLKEMPrivateKey<P>;

    #[test]
    fn the_known_answers_pass() {
        assert!(kat_matches(&KAT));
        assert!(keygen_matches(&KAT) && encaps_matches(&KAT) && decaps_matches(&KAT));
    }

    // The ciphertext `pqc::mlkem_lowmemory`'s self-test decapsulates with its seed keys, which
    // is OpenSSL's, is this implementation's of the encapsulation record's 𝑚 to the key
    // generation record's key.
    #[test]
    fn the_seed_keys_ciphertext_is_made_to_their_key() {
        // FIPS 203, Algorithm 16, line 3: dk = (dkPKE ‖ ek ‖ H(ek) ‖ 𝑧), dkPKE of 384𝑘 bytes.
        let ek: &[u8; EK_LEN] = KAT.keygen_dk[768..768 + EK_LEN].try_into().unwrap();
        let ek = MLKEMPublicKey::<MLKEM512Params>::decode_from(ek).unwrap();
        let (mut c, mut K) = ([0u8; CT_LEN], [0u8; MLKEM_SS_LEN]);
        MLKEM::<MLKEM512Params>::encaps_internal_out(&ek, &KAT.encaps_m, &mut c, &mut K);
        assert_eq!(c, KAT.seed_encaps_c);
        assert_eq!(K, KAT.seed_encaps_k);
    }

    // The plain and the expanded form of each key pass their check alone, and each fails it
    // alone on a wrong answer.
    #[test]
    fn each_form_of_a_key_is_checked() {
        let ek = MLKEMPublicKey::<P>::decode_from(&KAT.encaps_ek).unwrap();
        let dk = MLKEMPrivateKey::<P>::sk_decode_from(&KAT.decaps_dk).unwrap();
        assert!(encapsulates(&KAT, &ek) && expanded_encaps_matches(&KAT, &ek));
        assert!(decapsulates(&KAT, &dk) && expanded_decaps_matches(&KAT, &dk));
        let mut bad = KAT;
        bad.encaps_k[0] ^= 1;
        bad.reject_k[0] ^= 1;
        assert!(!encapsulates(&bad, &ek) && !expanded_encaps_matches(&bad, &ek));
        assert!(!decapsulates(&bad, &dk) && !expanded_decaps_matches(&bad, &dk));
    }

    // Each check rejects a flipped bit in every byte of its vector, so no byte is dead weight, and
    // `kat_matches` fails if any one check does.
    #[test]
    fn every_changed_byte_fails() {
        let keygen = |kat: &mut Kat, i| {
            flip(&mut [&mut kat.keygen_d, &mut kat.keygen_z, &mut kat.keygen_dk], i)
        };
        for i in (0..64 + DK_LEN).step_by(quick(61)) {
            let mut bad = KAT;
            keygen(&mut bad, i);
            assert!(!keygen_matches(&bad), "keyGen byte {i}");
        }
        let encaps = |kat: &mut Kat, i| {
            flip(
                &mut [&mut kat.encaps_ek, &mut kat.encaps_m, &mut kat.encaps_c, &mut kat.encaps_k],
                i,
            )
        };
        for i in (0..EK_LEN + 32 + CT_LEN + 32).step_by(quick(61)) {
            let mut bad = KAT;
            encaps(&mut bad, i);
            assert!(!encaps_matches(&bad), "encapsulation byte {i}");
        }
        let decaps = |kat: &mut Kat, i| {
            flip(
                &mut [
                    &mut kat.decaps_dk, &mut kat.decaps_c, &mut kat.decaps_k, &mut kat.reject_c,
                    &mut kat.reject_k,
                ],
                i,
            )
        };
        for i in (0..DK_LEN + 2 * (CT_LEN + 32)).step_by(quick(61)) {
            let mut bad = KAT;
            decaps(&mut bad, i);
            assert!(!decaps_matches(&bad), "decapsulation byte {i}");
        }
        // A check that fails fails the whole.
        let (mut a, mut b, mut c) = (KAT, KAT, KAT);
        keygen(&mut a, 64 + DK_LEN - 1);
        encaps(&mut b, EK_LEN + 32 + CT_LEN);
        decaps(&mut c, DK_LEN + 2 * (CT_LEN + 32) - 1);
        for bad in [a, b, c] {
            assert!(!kat_matches(&bad));
        }
    }

    // The decapsulation check tells the two paths apart: it fails when the ciphertext that must
    // be rejected yields the shared secret a decryption gives, and when the one that must be
    // accepted yields its implicit-rejection value.
    #[test]
    fn the_decapsulation_check_covers_both_paths() {
        let rejection_value = |c: &[u8; CT_LEN]| {
            let mut j = crate::mlkem_common::J::new();
            j.do_update(&KAT.decaps_dk[DK_LEN - 32..]);
            j.do_update(c);
            let mut out = [0u8; 32];
            j.finish_squeezer(&finish_token()).do_output_out(&mut out);
            out
        };
        assert_eq!(rejection_value(&KAT.reject_c), KAT.reject_k, "tcId 26 is rejected");
        assert_ne!(rejection_value(&KAT.decaps_c), KAT.decaps_k, "tcId 27 is accepted");

        // The accepted ciphertext rejected.
        let mut bad = KAT;
        bad.decaps_k = rejection_value(&KAT.decaps_c);
        assert!(!decaps_matches(&bad));
        // The rejected ciphertext answered with anything but its rejection value.
        let mut bad = KAT;
        bad.reject_k = KAT.decaps_k;
        assert!(!decaps_matches(&bad));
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

    fn runs<T>(name: &str, expected: usize, operation: impl FnOnce() -> T) -> T {
        let before = PCT_RUNS.get();
        let out = operation();
        assert_eq!(PCT_RUNS.get() - before, expected, "{name}");
        out
    }

    // Every way of generating a key pair runs the pair-wise consistency test, once, on every
    // parameter set; what rebuilds or imports a key, or only uses one, does not.
    #[test]
    fn every_key_generation_runs_the_consistency_test() {
        fn generations<Q: MLKEMParams>() {
            type K<Q> = MLKEMPrivateKey<Q>;
            runs("generate", 1, || K::<Q>::generate(&mut rng()).unwrap());
            runs("generate_out", 1, || {
                K::<Q>::generate_out(&mut rng(), &mut K::<Q>::zeroized()).unwrap()
            });
            runs("from_seed", 1, || K::<Q>::from_seed(&seed()).unwrap());
            runs("from_seed_out", 1, || {
                K::<Q>::from_seed_out(&seed(), &mut K::<Q>::zeroized()).unwrap()
            });
        }
        generations::<MLKEM512Params>();
        generations::<MLKEM768Params>();
        generations::<MLKEM1024Params>();

        let (pk, sk) = Key::from_seed(&seed()).unwrap();
        let encoded: [u8; DK_LEN] = sk.encode();
        runs("from_bytes", 0, || Key::from_bytes(&encoded).unwrap());
        runs("sk_decode", 0, || Key::sk_decode(&encoded).unwrap());
        runs("keygen_from_seed_and_encoded", 0, || {
            MLKEM::<P>::keygen_from_seed_and_encoded(&seed(), &encoded).unwrap()
        });
        let (ct, _ss): ([u8; CT_LEN], _) = runs("encaps", 0, || {
            use bouncycastle_core::kem_key::EncapsulatingKey;
            pk.encaps(&mut rng(), ()).unwrap()
        });
        runs("decaps_from_seed", 0, || MLKEM::<P>::decaps_from_seed(&seed(), &ct).unwrap());
        runs("decaps", 0, || {
            use bouncycastle_core::kem_key::DecapsulatingKey;
            sk.decaps(&ct, ()).unwrap()
        });
    }

    fn rng() -> FixedSeedRNG<[u8; 64]> {
        let mut rng = FixedSeedRNG::new([0x5a; 64]);
        rng.set_security_strength(SecurityStrength::_256bit);
        rng
    }

    fn seed() -> KeyMaterial<64> {
        let mut seed = KeyMaterial::<64>::from_bytes_as_type(&[0xa5; 64], KeyType::Seed).unwrap();
        seed.set_security_strength(SecurityStrength::_256bit).unwrap();
        seed
    }

    /// A key whose 𝐬̂ is another key's: it holds an encapsulation key it does not decapsulate
    /// for.
    fn mismatched() -> Key {
        let (_, sk) = Key::from_seed(&seed()).unwrap();
        let other = Key::sk_decode_from(&KAT.decaps_dk).unwrap();
        let mut s_hat = Secret::<<P as MLKEMParams>::VecK>::new();
        *s_hat = *other.s_hat();
        let mut z = Secret::<[u8; 32]>::new();
        z.copy_from_slice(&**sk.z());
        Key::new(s_hat, sk.ek().clone(), z, None)
    }

    // The test's comparison accepts the key key generation makes and refuses one whose 𝐬̂ is
    // not the one its encapsulation key was made from. The comparison alone:
    // `accept_generated`, which also enters the error state, is in the child test below.
    #[test]
    fn the_consistency_check_tells_pairs_apart() {
        let (_, sk) = Key::from_seed(&seed()).unwrap();
        assert!(P::encaps_decaps_agree(&sk));
        assert!(!P::encaps_decaps_agree(&mismatched()));
    }

    #[test]
    fn a_failed_pct_in_key_generation_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "mlkem::self_test::tests::child_a_failed_pct_enters_the_error_state",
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
        let (_, mut sk) = Key::from_seed(&seed()).unwrap();
        // Key generation's last step accepts the key it made, and leaves it as it is.
        let made = sk.clone();
        assert_eq!(accept_generated(&mut sk), Ok(()));
        assert!(sk == made);
        assert_eq!(error_state(), None);
        // Handed a key that does not decapsulate for the encapsulation key it holds, it
        // refuses it.
        let mut sk = mismatched();
        assert_eq!(accept_generated(&mut sk), Err(self_test_gate::PCT_FAILED));
        assert!(sk == Key::zeroized(), "the refused private key is zeroized");
        assert!(*sk.ek() == MLKEMPublicKey::ZEROIZED, "and the public key it held");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::MLKEM));
        assert_eq!(self_test_status(), SelfTestStatus::Failed);
        assert_eq!(
            Key::generate(&mut rng()).err(),
            Some(KEMError::SelfTestNotPassed(SelfTestStatus::Failed))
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
