//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for this implementation of ML-KEM,
//! the status that gates its services on it, and the pair-wise consistency test on every key
//! pair it generates. Only compiled with the `fips` cargo feature.
//!
//! As `pqc::mlkem`'s, whose module docs give the requirements: this is the second
//! implementation of the algorithm, self-tested separately (IG 10.3.A GeneralNote1), with a
//! status of its own, against the same ML-KEM-512 known answers
//! (`mlkem_common::self_test_kat`), through FIPS 203's Algorithms 16, 17 and 18.
//!
//! # How the KAT reaches ML-KEM before it is available
//!
//! It calls the functions every key generation, encapsulation and decapsulation of the module
//! goes through, which are below the gates: both of the ways a key is filled from a seed
//! (`new_with_pk`, `fill_with_pk_out`) with `full_sk_out`, `encaps_internal_out`, and
//! `decaps_internal_out`. This module's private key is the seed, and the decapsulation answers
//! are over an encoded decapsulation key, so that check runs `decaps_internal_out` over a key
//! that reads 𝐬̂, 𝐭̂, 𝜌, H(ek) and 𝑧 out of the encoding ([`EncodedKey`]). The module's own keys
//! are then run through it: the seed key and the expanded key of the key generation record's
//! seed decapsulate a ciphertext made to that key and one that was not, to answers computed
//! for them (`mlkem_common::self_test_kat` says how). [`self_test`] runs the SHA-3 self-test
//! first, as `pqc::mlkem`'s does.
//!
//! The self-test runs on the stack of a first use, so each check is a frame of its own, a key
//! is filled where it lives, and an encoding or a public key is on the stack only while it is
//! read: its depth is that of one decapsulation with the expanded key.
//!
//! # The pair-wise consistency test
//!
//! As `pqc::mlkem`'s: Algorithms 17 and 18 over a fixed 𝑚, under key generation's stack wipe,
//! before key generation returns the pair. The seed key holds no 𝐬̂ or 𝐭̂, so its decapsulation
//! derives both again, as every decapsulation with that key does.

#![allow(non_snake_case)]

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    opaque,
};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;

use crate::mlkem_common::polynomial::Polynomial;
use crate::mlkem_common::self_test_gate;
use crate::mlkem_common::self_test_kat::{CT_LEN, DK_LEN, EK_LEN, Kat};
use crate::mlkem_lowmemory::low_memory_helpers::unpack_t_hat_row;
use crate::mlkem_lowmemory::mlkem::{MLKEM, MLKEM_SEED_LEN, MLKEM_SS_LEN};
use crate::mlkem_lowmemory::mlkem_keys::{
    MLKEMPrivateKeyInternalTrait, MLKEMPrivateKeyTrait, MLKEMPublicKey, MLKEMSeedPrivateKey,
    MLKEMSeedPrivateKeyExpanded,
};
use crate::mlkem_lowmemory::params::{CiphertextLen, MLKEM512Params, MLKEMParams, PrivateKeyLen};

/// The status of this implementation's ML-KEM self-test. Only [`self_test`] runs it, so only
/// this KAT can make it `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::MLKEMLowMemory);

/// The answers [`self_test`] runs against: the known ones, except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="mlkem_lowmemory"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the
/// encapsulation's shared secret is wrong, so that the self-test fails as it would on a fault in
/// the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "mlkem_lowmemory"))]
static SELF_TEST_KAT: &Kat = &crate::mlkem_common::self_test_kat::SELF_TEST_KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "mlkem_lowmemory")]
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
/// use bouncycastle_pqc::mlkem_lowmemory::{self_test, self_test_status};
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
/// decapsulation, the making of a worker, the decoding of a private key, and the deriving of a
/// public key or of the FIPS 203 encoding from one), on every parameter set. The KAT does not come
/// through here, so the run this starts never re-enters it.
#[inline(always)]
pub(in crate::mlkem_lowmemory) fn require_passed() -> Result<(), KEMError> {
    self_test_gate::require_passed(&STATUS, self_test)
}

/// [`require_passed`] for a function that returns no `Result`.
///
/// # Panics
/// If the gate refuses, saying why.
#[inline(always)]
pub(in crate::mlkem_lowmemory) fn assert_passed() {
    if let Err(e) = require_passed() {
        self_test_gate::refuse(SERVICE, e)
    }
}

/// The name of the service in a panic.
const SERVICE: &str = "ML-KEM (low-memory)";

/// What a private key's decoder, which returns a message and no status, reports when the gate
/// refuses.
pub(in crate::mlkem_lowmemory) const NOT_OPERATIONAL: &str = "ML-KEM (low-memory) cannot be \
     used: its FIPS 140-3 self-test has not passed, the module is in the error state, or its \
     pre-operational self-tests have not passed";

/// The gate a private key passes before it or its seed is written out: the module-wide one,
/// and not the ML-KEM self-test, since writing out what the key holds runs no ML-KEM. A
/// plaintext private key is data output (AS03.07, quoted in the `bouncycastle-fips` crate
/// docs).
///
/// # Panics
/// If the gate refuses.
#[inline(always)]
pub(in crate::mlkem_lowmemory) fn assert_encodable() {
    bouncycastle_digest::integrity::require_module_gate(SERVICE);
}

/// The pair-wise consistency test on a key pair key generation has just made: `Ok` if a shared
/// secret encapsulated to `pk` is the shared secret `sk` decapsulates. Otherwise the module
/// enters the error state, naming this implementation, and the pair must not be used.
fn pairwise_consistency_test<P: MLKEMParams>(
    pk: &MLKEMPublicKey<P>,
    sk: &MLKEMSeedPrivateKey<P>,
) -> Result<(), KEMError> {
    #[cfg(test)]
    tests::PCT_RUNS.with(|runs| runs.set(runs.get() + 1));
    if P::encaps_decaps_agree(pk, sk) {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::MLKEMLowMemory);
        Err(self_test_gate::PCT_FAILED)
    }
}

/// Key generation's last step: the pair-wise consistency test on the pair it made. On a failure
/// both keys are zeroized, so that the pair is never the caller's.
pub(in crate::mlkem_lowmemory) fn accept_generated<P: MLKEMParams>(
    pk: &mut MLKEMPublicKey<P>,
    sk: &mut MLKEMSeedPrivateKey<P>,
) -> Result<(), KEMError> {
    let tested = pairwise_consistency_test(pk, sk);
    if tested.is_err() {
        pk.clear();
        sk.clear();
    }
    tested
}

/// Whether the shared secret of a ciphertext encapsulated to `pk` (Algorithm 17, with
/// [`self_test_gate::PCT_M`]) is the one `sk` decapsulates (Algorithm 18): what
/// [`MLKEMParams::encaps_decaps_agree`] runs with the ciphertext length of its parameter set.
/// It has no stack wipe of its own: it runs under key generation's, whose size covers it
/// (decapsulation's intermediates depend on 𝜎, and the ciphertext and the two shared secrets on
/// the key pair).
pub(in crate::mlkem_lowmemory) fn encaps_decaps_agree<P, const CT_LEN: usize>(
    pk: &MLKEMPublicKey<P>,
    sk: &MLKEMSeedPrivateKey<P>,
) -> bool
where
    P: MLKEMParams + CiphertextLen<CT_LEN>,
{
    let mut ct = Secret::<[u8; CT_LEN]>::new();
    let mut K = Secret::<[u8; MLKEM_SS_LEN]>::new();
    let mut K_prime = Secret::<[u8; MLKEM_SS_LEN]>::new();
    pct_encaps::<P, CT_LEN>(pk, &mut ct, &mut K);
    pct_decaps::<P, CT_LEN>(sk, &ct, &mut K_prime);
    ct_eq_bytes(&*K, &*K_prime)
}

/// The encapsulation of [`encaps_decaps_agree`].
// Neither half is inlined: the two frames then follow one another, and key generation's wipe
// is sized for the deeper and not for their sum.
#[inline(never)]
fn pct_encaps<P, const CT_LEN: usize>(
    pk: &MLKEMPublicKey<P>,
    ct: &mut [u8; CT_LEN],
    K: &mut [u8; MLKEM_SS_LEN],
) where
    P: MLKEMParams + CiphertextLen<CT_LEN>,
{
    MLKEM::<P>::encaps_internal_out(pk, &self_test_gate::PCT_M, ct, K);
}

/// The decapsulation of [`encaps_decaps_agree`].
#[inline(never)]
fn pct_decaps<P, const CT_LEN: usize>(
    sk: &MLKEMSeedPrivateKey<P>,
    ct: &[u8; CT_LEN],
    K_prime: &mut [u8; MLKEM_SS_LEN],
) where
    P: MLKEMParams + CiphertextLen<CT_LEN>,
{
    MLKEM::<P>::decaps_internal_out(sk, ct, K_prime);
}

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    keygen_matches(kat) && encaps_matches(kat) && decaps_matches(kat) && seed_keys_match(kat)
}

/// The key generation record's (𝑑, 𝑧), typed as a key's decoder types the seed it is given.
fn kat_seed(kat: &Kat) -> Option<KeyMaterial<MLKEM_SEED_LEN>> {
    let mut seed = Secret::<[u8; MLKEM_SEED_LEN]>::new();
    seed[..32].copy_from_slice(&kat.keygen_d);
    seed[32..].copy_from_slice(&kat.keygen_z);
    let mut seed = KeyMaterial::<MLKEM_SEED_LEN>::from_bytes(&*seed).ok()?;
    do_hazardous_operations(&mut seed, |seed| {
        seed.set_key_type(KeyType::Seed)?;
        seed.set_security_strength(SecurityStrength::_256bit)
    })
    .ok()?;
    Some(seed)
}

/// FIPS 203, Algorithm 16 (ML-KEM.KeyGen_internal): the decapsulation key of (𝑑, 𝑧) is
/// `kat.keygen_dk`, which holds the encapsulation key, by each of the two ways the module fills
/// a key from a seed.
// The three checks are never inlined, so that their frames follow one another and the
// self-test's stack is the deepest of them, not their sum.
#[inline(never)]
fn keygen_matches(kat: &Kat) -> bool {
    let Some(seed) = kat_seed(kat) else {
        return false;
    };
    keygen_returning_matches(kat, &seed) && keygen_in_place_matches(kat, &seed)
}

/// The key with the public key returned, which is how `new`, `from_seed_out`, `generate_out`
/// and the decoders make one. Its own frame, as [`keygen_in_place_matches`] is, so that one
/// key pair and one encoding are on the stack at a time.
#[inline(never)]
fn keygen_returning_matches(kat: &Kat, seed: &KeyMaterial<MLKEM_SEED_LEN>) -> bool {
    let Ok((sk, pk)) = MLKEMSeedPrivateKey::<MLKEM512Params>::new_with_pk(seed) else {
        return false;
    };
    encodes_to_the_answer(kat, &sk, &pk)
}

/// Whether the pair encodes as `kat.keygen_dk`. Its own frame: the encoding is not on the stack
/// while the pair is generated.
#[inline(never)]
fn encodes_to_the_answer(
    kat: &Kat,
    sk: &MLKEMSeedPrivateKey<MLKEM512Params>,
    pk: &MLKEMPublicKey<MLKEM512Params>,
) -> bool {
    let mut dk = [0u8; DK_LEN];
    sk.full_sk_out(pk, &mut dk);
    dk == kat.keygen_dk
}

/// The pair written in place, which is how `from_seed` and `generate` make one.
#[inline(never)]
fn keygen_in_place_matches(kat: &Kat, seed: &KeyMaterial<MLKEM_SEED_LEN>) -> bool {
    let mut sk = MLKEMSeedPrivateKey::<MLKEM512Params>::zeroized();
    let mut pk = MLKEMPublicKey::<MLKEM512Params>::zeroized();
    sk.fill_with_pk_out(seed, &mut pk).is_ok() && encodes_to_the_answer(kat, &sk, &pk)
}

/// FIPS 203, Algorithm 17 (ML-KEM.Encaps_internal): 𝑚 encapsulated to `kat.encaps_ek` gives
/// `kat.encaps_c` and `kat.encaps_k`.
#[inline(never)]
fn encaps_matches(kat: &Kat) -> bool {
    let Ok(ek) = MLKEMPublicKey::<MLKEM512Params>::decode_from(&kat.encaps_ek) else {
        return false;
    };
    let mut c = [0u8; CT_LEN];
    let mut K = [0u8; MLKEM_SS_LEN];
    MLKEM::<MLKEM512Params>::encaps_internal_out(&ek, &kat.encaps_m, &mut c, &mut K);
    c == kat.encaps_c && K == kat.encaps_k
}

/// FIPS 203, Algorithm 18 (ML-KEM.Decaps_internal): `kat.decaps_dk` decapsulates
/// `kat.decaps_c`, which was made to it, to `kat.decaps_k`, and `kat.reject_c`, which was not,
/// to the implicit-rejection value `kat.reject_k`.
#[inline(never)]
fn decaps_matches(kat: &Kat) -> bool {
    let dk = EncodedKey { dk: &kat.decaps_dk };
    let mut K = [0u8; MLKEM_SS_LEN];
    MLKEM::<MLKEM512Params>::decaps_internal_out(&dk, &kat.decaps_c, &mut K);
    let accepted = K == kat.decaps_k;
    MLKEM::<MLKEM512Params>::decaps_internal_out(&dk, &kat.reject_c, &mut K);
    accepted && K == kat.reject_k
}

/// Algorithm 18 with the module's own two private keys, which [`decaps_matches`] does not run:
/// the key of the key generation record's (𝑑, 𝑧), as the seed key and as the expanded key,
/// decapsulates `kat.seed_encaps_c`, which was made to it, to `kat.seed_encaps_k`, and
/// `kat.reject_c` to `kat.seed_reject_k`.
#[inline(never)]
fn seed_keys_match(kat: &Kat) -> bool {
    let Some(seed) = kat_seed(kat) else {
        return false;
    };
    seed_key_matches(kat, &seed) && expanded_key_matches(kat, &seed)
}

/// The seed key's part of [`seed_keys_match`]. Neither part is inlined: one key and its frames
/// are on the stack at a time.
#[inline(never)]
fn seed_key_matches(kat: &Kat, seed: &KeyMaterial<MLKEM_SEED_LEN>) -> bool {
    let mut sk = MLKEMSeedPrivateKey::<MLKEM512Params>::zeroized();
    seed_key_filled(&mut sk, seed) && decapsulates(kat, &sk)
}

/// `sk` filled from `seed`, in a frame of its own: the public key that is derived on the way
/// is not on the stack while the key decapsulates.
#[inline(never)]
fn seed_key_filled(
    sk: &mut MLKEMSeedPrivateKey<MLKEM512Params>,
    seed: &KeyMaterial<MLKEM_SEED_LEN>,
) -> bool {
    let mut pk = MLKEMPublicKey::<MLKEM512Params>::zeroized();
    sk.fill_with_pk_out(seed, &mut pk).is_ok()
}

/// The expanded key's part of [`seed_keys_match`]: the key with its stored 𝐭̂.
#[inline(never)]
fn expanded_key_matches(kat: &Kat, seed: &KeyMaterial<MLKEM_SEED_LEN>) -> bool {
    let mut sk = MLKEMSeedPrivateKeyExpanded::<MLKEM512Params>::zeroized();
    sk.fill_for_self_test(seed).is_ok() && decapsulates(kat, &sk)
}

/// Whether `sk`, a key of the key generation record's seed, decapsulates the two ciphertexts
/// to their answers.
fn decapsulates<DK: MLKEMPrivateKeyInternalTrait<MLKEM512Params>>(kat: &Kat, sk: &DK) -> bool {
    let mut K = [0u8; MLKEM_SS_LEN];
    MLKEM::<MLKEM512Params>::decaps_internal_out(sk, &kat.seed_encaps_c, &mut K);
    let accepted = K == kat.seed_encaps_k;
    MLKEM::<MLKEM512Params>::decaps_internal_out(sk, &kat.reject_c, &mut K);
    accepted && K == kat.seed_reject_k
}

/// Where 𝐬̂ ends in an ML-KEM-512 decapsulation key, dk = (dkPKE ‖ ek ‖ H(ek) ‖ 𝑧) of FIPS 203,
/// Algorithm 16, line 3: dkPKE is 384𝑘 bytes.
const S_HAT_END: usize = DK_LEN - 64 - EK_LEN;
/// Where 𝜌, the last 32 bytes of ek, begins.
const RHO: usize = S_HAT_END + EK_LEN - 32;

/// An ML-KEM-512 decapsulation key in its FIPS 203 encoding, which this module's keys do not
/// hold: the key the decapsulation check runs Algorithm 18 over, lines 1 to 4 of which are the
/// offsets here. Nothing else makes one.
struct EncodedKey<'a> {
    dk: &'a [u8; DK_LEN],
}

impl EncodedKey<'_> {
    /// The 32 bytes of the encoding from `at`.
    fn bytes32(&self, at: usize) -> &[u8; 32] {
        self.dk[at..at + 32].try_into().expect("32 bytes")
    }
}

impl MLKEMPrivateKeyInternalTrait<MLKEM512Params> for EncodedKey<'_> {
    fn from_keymaterial_with_pk(
        _seed: &KeyMaterial<64>,
    ) -> Result<(Self, MLKEMPublicKey<MLKEM512Params>), KEMError> {
        unreachable!("the self-test's key is not made from a seed")
    }

    fn z(&self) -> &[u8; 32] {
        self.bytes32(DK_LEN - 32)
    }

    fn check_filled(&self) -> Result<(), KEMError> {
        Ok(())
    }

    // Algorithm 15 (K-PKE.Decrypt), line 5, a row at a time: 𝐬̂ ← ByteDecode12(dkPKE).
    fn compute_s_hat_row_out(&self, idx: usize, s_hat_i: &mut Polynomial) {
        *s_hat_i = unpack_t_hat_row(&self.dk[..S_HAT_END], idx);
    }

    fn rho(&self) -> &[u8; 32] {
        self.bytes32(RHO)
    }

    fn t_hat_packed(&self) -> [u8; S_HAT_END] {
        self.dk[S_HAT_END..RHO].try_into().expect("384k bytes")
    }
}

// Decapsulation asks its key for nothing here but H(ek).
impl MLKEMPrivateKeyTrait<MLKEM512Params> for EncodedKey<'_> {
    fn from_keymaterial(_seed: &KeyMaterial<64>) -> Result<Self, KEMError> {
        unreachable!("the self-test's key is not made from a seed")
    }

    fn seed(&self) -> KeyMaterial<64> {
        unreachable!("the self-test's key holds no seed")
    }

    fn pk(&self) -> Result<MLKEMPublicKey<MLKEM512Params>, KEMError> {
        unreachable!("the self-test's key is read through the internal trait")
    }

    fn pk_hash(&self) -> &[u8; 32] {
        self.bytes32(DK_LEN - 64)
    }

    fn encode_full_sk<const FULL_SK_LEN: usize>(&self) -> [u8; FULL_SK_LEN]
    where
        MLKEM512Params: PrivateKeyLen<FULL_SK_LEN>,
    {
        unreachable!("the self-test's key is not encoded")
    }

    fn encode_full_sk_out<const FULL_SK_LEN: usize>(&self, _out: &mut [u8; FULL_SK_LEN]) -> usize
    where
        MLKEM512Params: PrivateKeyLen<FULL_SK_LEN>,
    {
        unreachable!("the self-test's key is not encoded")
    }

    fn sk_decode(_sk: &[u8; MLKEM_SEED_LEN]) -> Self {
        unreachable!("the self-test's key is not made from a seed")
    }
}

// As `pqc::mlkem`'s unit tests: none of these fails STATUS or enters the module error state,
// except in a child process; the `mlkem_lowmemory_fips_*` integration tests have the rest.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::mlkem_common::self_test_kat::KAT;
    use crate::mlkem_lowmemory::mlkem::MLKEMTrait;
    use crate::mlkem_lowmemory::params::{MLKEM768Params, MLKEM1024Params};
    use bouncycastle_core::fips::error_state;
    use bouncycastle_core::hazmat::{FixedSeedRNG, finish_token};
    use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
    use bouncycastle_core::traits::{
        Hash, KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey, XOFSqueezer,
    };
    use core::cell::Cell;
    use std::string::String;

    type P = MLKEM512Params;
    type Key = MLKEMSeedPrivateKey<P>;

    #[test]
    fn the_known_answers_pass() {
        assert!(kat_matches(&KAT));
        assert!(keygen_matches(&KAT) && encaps_matches(&KAT) && decaps_matches(&KAT));
        assert!(seed_keys_match(&KAT));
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
        // The seed keys' check reads the seed, the two ciphertexts and their answers.
        let seed_keys = |kat: &mut Kat, i| {
            flip(
                &mut [
                    &mut kat.keygen_d, &mut kat.keygen_z, &mut kat.seed_encaps_c,
                    &mut kat.reject_c, &mut kat.seed_encaps_k, &mut kat.seed_reject_k,
                ],
                i,
            )
        };
        for i in (0..64 + 2 * CT_LEN + 64).step_by(quick(61)) {
            let mut bad = KAT;
            seed_keys(&mut bad, i);
            assert!(!seed_keys_match(&bad), "seed keys byte {i}");
        }
        // A check that fails fails the whole.
        let (mut a, mut b, mut c, mut d) = (KAT, KAT, KAT, KAT);
        keygen(&mut a, 64 + DK_LEN - 1);
        encaps(&mut b, EK_LEN + 32 + CT_LEN);
        decaps(&mut c, DK_LEN + 2 * (CT_LEN + 32) - 1);
        seed_keys(&mut d, 64 + 2 * CT_LEN + 64 - 1);
        for bad in [a, b, c, d] {
            assert!(!kat_matches(&bad));
        }
    }

    // Each of the module's two private keys fails the check alone: the seed key and the
    // expanded key are run separately, and each over both paths.
    #[test]
    fn the_seed_keys_check_runs_both_keys_over_both_paths() {
        let seed = kat_seed(&KAT).unwrap();
        assert!(seed_key_matches(&KAT, &seed));
        assert!(expanded_key_matches(&KAT, &seed));
        for change in [
            |kat: &mut Kat| kat.seed_encaps_k = kat.seed_reject_k,
            |kat: &mut Kat| kat.seed_reject_k = kat.seed_encaps_k,
            // A ciphertext that was not made to the key is not accepted by either.
            |kat: &mut Kat| kat.seed_encaps_c[0] ^= 1,
        ] {
            let mut bad = KAT;
            change(&mut bad);
            assert!(!seed_key_matches(&bad, &seed));
            assert!(!expanded_key_matches(&bad, &seed));
        }
    }

    // The ciphertext the seed keys decapsulate, which is OpenSSL's, is this implementation's of
    // the encapsulation record's 𝑚 to the key generation record's key.
    #[test]
    fn the_seed_keys_ciphertext_is_made_to_their_key() {
        let ek: &[u8; EK_LEN] = KAT.keygen_dk[S_HAT_END..S_HAT_END + EK_LEN].try_into().unwrap();
        let ek = MLKEMPublicKey::<P>::decode_from(ek).unwrap();
        let (mut c, mut K) = ([0u8; CT_LEN], [0u8; MLKEM_SS_LEN]);
        MLKEM::<P>::encaps_internal_out(&ek, &KAT.encaps_m, &mut c, &mut K);
        assert_eq!(c, KAT.seed_encaps_c);
        assert_eq!(K, KAT.seed_encaps_k);
    }

    // The key the self-test fills in place is the key `from_keymaterial` makes of the seed.
    #[test]
    fn the_expanded_key_filled_in_place_is_the_constructed_one() {
        let seed = kat_seed(&KAT).unwrap();
        let mut filled = MLKEMSeedPrivateKeyExpanded::<P>::zeroized();
        filled.fill_for_self_test(&seed).unwrap();
        let (made, pk) = MLKEMSeedPrivateKeyExpanded::<P>::from_keymaterial_with_pk(&seed).unwrap();
        assert_eq!(filled.t_hat_packed(), made.t_hat_packed());
        assert_eq!(
            filled.t_hat_packed(),
            *crate::mlkem_lowmemory::mlkem_keys::MLKEMPublicKeyTrait::t_hat_packed(&pk)
        );
        assert_eq!(filled.rho(), made.rho());
        assert_eq!(filled.pk_hash(), made.pk_hash());
        assert_eq!(filled.z(), made.z());
        assert_eq!(filled.pk_hash(), &KAT.keygen_dk[DK_LEN - 64..DK_LEN - 32]);
    }

    // The decapsulation check tells the two paths apart: it fails when the ciphertext that must
    // be accepted yields its implicit-rejection value, and when the one that must be rejected
    // yields anything else.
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

        let mut bad = KAT;
        bad.decaps_k = rejection_value(&KAT.decaps_c);
        assert!(!decaps_matches(&bad));
        let mut bad = KAT;
        bad.reject_k = KAT.decaps_k;
        assert!(!decaps_matches(&bad));
    }

    // The key the decapsulation check reads out of an encoding is the key the module makes of
    // the seed that encoding came from: the same 𝐬̂ rows, 𝐭̂, 𝜌, H(ek) and 𝑧.
    #[test]
    fn the_encoded_key_is_the_seed_keys() {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&KAT.keygen_d);
        seed[32..].copy_from_slice(&KAT.keygen_z);
        let sk = Key::sk_decode(&seed);
        let encoded = EncodedKey { dk: &KAT.keygen_dk };
        for i in 0..2 {
            let (mut a, mut b) = (Polynomial::new(), Polynomial::new());
            sk.compute_s_hat_row_out(i, &mut a);
            a.poly_reduce();
            encoded.compute_s_hat_row_out(i, &mut b);
            let canonical = |c: i16| c.rem_euclid(crate::mlkem_common::q);
            assert!(a.coeffs.iter().zip(b.coeffs.iter()).all(|(a, b)| canonical(*a) == *b));
        }
        assert_eq!(sk.t_hat_packed(), encoded.t_hat_packed());
        assert_eq!(sk.rho(), encoded.rho());
        assert_eq!(sk.pk_hash(), encoded.pk_hash());
        assert_eq!(MLKEMPrivateKeyInternalTrait::z(&sk), encoded.z());
        assert_eq!(encoded.check_filled(), Ok(()));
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
            type K<Q> = MLKEMSeedPrivateKey<Q>;
            runs("generate", 1, || K::<Q>::generate(&mut rng()).unwrap());
            runs("generate_out", 1, || {
                K::<Q>::generate_out(&mut rng(), &mut K::<Q>::zeroized()).unwrap()
            });
            runs("from_seed", 1, || K::<Q>::from_seed(&seed()).unwrap());
            runs("from_seed_out", 1, || {
                K::<Q>::from_seed_out(&seed(), &mut K::<Q>::zeroized()).unwrap()
            });
            runs("new", 1, || K::<Q>::new(&seed()).unwrap());
            runs("from_keymaterial", 1, || K::<Q>::from_keymaterial(&seed()).unwrap());
            runs("expanded from_keymaterial", 1, || {
                MLKEMSeedPrivateKeyExpanded::<Q>::from_keymaterial(&seed()).unwrap()
            });
        }
        generations::<MLKEM512Params>();
        generations::<MLKEM768Params>();
        generations::<MLKEM1024Params>();

        let (pk, sk) = Key::from_seed(&seed()).unwrap();
        let encoded: [u8; 64] = sk.encode();
        runs("from_bytes", 0, || Key::from_bytes(&encoded).unwrap());
        runs("sk_decode", 0, || Key::sk_decode(&encoded));
        runs("expanded from_bytes", 0, || {
            MLKEMSeedPrivateKeyExpanded::<P>::from_bytes(&encoded).unwrap()
        });
        runs("expanded sk_decode", 0, || MLKEMSeedPrivateKeyExpanded::<P>::sk_decode(&encoded));
        runs("expand", 0, || MLKEMSeedPrivateKeyExpanded::<P>::from(&sk));
        runs("pk", 0, || sk.pk().unwrap());
        let full: [u8; DK_LEN] = runs("encode_full_sk", 0, || sk.encode_full_sk());
        runs("keygen_from_seed_and_encoded", 0, || {
            MLKEM::<P>::keygen_from_seed_and_encoded(&seed(), &full).unwrap()
        });
        let (ct, _ss): ([u8; CT_LEN], _) = runs("encaps", 0, || pk.encaps(&mut rng(), ()).unwrap());
        runs("decaps_from_seed", 0, || MLKEM::<P>::decaps_from_seed(&seed(), &ct).unwrap());
        runs("decaps", 0, || sk.decaps(&ct, ()).unwrap());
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

    /// A public key and a private key of different seeds.
    fn mismatched() -> (MLKEMPublicKey<P>, Key) {
        let (_, sk) = Key::from_seed(&seed()).unwrap();
        let pk = Key::sk_decode(&[0x3c; 64]).pk().unwrap();
        (pk, sk)
    }

    // The test's comparison accepts the pair key generation makes and refuses a private key
    // with another's public key. The comparison alone: `accept_generated`, which also enters
    // the error state, is in the child test below.
    #[test]
    fn the_consistency_check_tells_pairs_apart() {
        let (pk, sk) = Key::from_seed(&seed()).unwrap();
        assert!(P::encaps_decaps_agree(&pk, &sk));
        let (pk, sk) = mismatched();
        assert!(!P::encaps_decaps_agree(&pk, &sk));
    }

    #[test]
    fn a_failed_pct_in_key_generation_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "mlkem_lowmemory::self_test::tests::child_a_failed_pct_enters_the_error_state",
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
        let (mut pk, mut sk) = Key::from_seed(&seed()).unwrap();
        // Key generation's last step accepts the pair it made, and leaves it as it is.
        let made = (pk.clone(), sk.clone());
        assert_eq!(accept_generated(&mut pk, &mut sk), Ok(()));
        assert!(pk == made.0 && sk == made.1);
        assert_eq!(error_state(), None);
        // Handed a pair that is not one, it refuses it.
        let (mut pk, mut sk) = mismatched();
        assert_eq!(accept_generated(&mut pk, &mut sk), Err(self_test_gate::PCT_FAILED));
        assert!(sk == Key::zeroized(), "the refused private key is zeroized");
        assert_eq!(PublicKey::<EK_LEN>::encode(&pk), [0u8; EK_LEN], "and the public key");
        assert!(std::format!("{pk:?}").ends_with("(no key)"), "with the hash it held");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::MLKEMLowMemory));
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
