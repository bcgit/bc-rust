//! The FIPS 140-3 cryptographic algorithm self-test (CAST) for this implementation of ML-DSA,
//! the status that gates its services on it, and the pair-wise consistency test on every key
//! pair it generates. Only compiled with the `fips` cargo feature.
//!
//! The requirements are FIPS 140-3 IG 10.3.A Resolution 15 with its Notes 23 to 26, GeneralNote1
//! and Additional Comment 1, quoted in the `bouncycastle-fips` crate docs. The known answers,
//! one ML-DSA-44 case of the list Note23 names, are in `mldsa_common::self_test_kat`, which
//! `pqc::mldsa_lowmemory`'s self-test runs too.
//!
//! # How the KAT reaches ML-DSA before it is available
//!
//! It calls the functions every key generation, signature and verification of the module goes
//! through, which are below the gates, on the module's own key types: `fill` (FIPS 204,
//! Algorithm 6), and `sign_internal` and `verify_internal` (Algorithms 7 and 8) through each
//! key's `sign_mu_below_gate_out` and `verify_mu_below_gate`. A private key decoded from the
//! vector's encoding signs and a public key decoded from its encoding verifies; then the pair
//! key generation made of the vector's seed does both again as the expanded keys, which carry
//! the matrix 𝐀̂ the plain keys expand at each call. 𝜇 is computed here from 𝑀′, since the
//! module's Algorithms 7 and 8 take 𝜇 in its place. [`self_test`] runs the SHA-3 self-test
//! first, ML-DSA's H and G being SHAKE256 and SHAKE128 through `bouncycastle-digest`'s gated
//! types; if another thread enters the error state while the KAT runs, a hash in it panics.
//!
//! What the KAT does not run is in the module docs, "The `fips` feature".
//!
//! # The pair-wise consistency test
//!
//! Key generation's last step ([`accept_generated`]): the private key signs
//! `mldsa_common::self_test_gate::PCT_MSG`, deterministically, and the public key verifies the
//! signature, each building 𝜇 from its own hash of the public key. A pair that fails is
//! zeroized, the module enters the error state and key generation returns
//! [`SignatureError::ConsistencyCheckFailed`].

#![allow(non_snake_case)]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestStatusCell, SelfTestedAlgorithm, enter_error_state,
    opaque,
};
use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;

use crate::mldsa::mldsa_keys::{
    MLDSAPrivateKey, MLDSAPrivateKeyExpanded, MLDSAPrivateKeyTrait, MLDSAPublicKey,
    MLDSAPublicKeyExpanded, SignMuWithRnd, StoredTr,
};
use crate::mldsa::params::{MLDSA44Params, MLDSAParams, SignatureLen};
use crate::mldsa_common::self_test_gate::{self, CrateOnly, kat_mu, pct_mu};
use crate::mldsa_common::self_test_kat::{Kat, PK_LEN, SIG_LEN, SK_LEN};
use crate::mldsa_common::{MLDSA_RND_LEN, MLDSA_TR_LEN};

/// The status of this implementation's ML-DSA self-test. Only [`self_test`] runs it, so only
/// this KAT can make it `Passed`.
static STATUS: SelfTestStatusCell = SelfTestStatusCell::new(SelfTestedAlgorithm::MLDSA);

/// The answers [`self_test`] runs against: the known ones, except in a fault-induction build
/// (`--cfg 'bouncycastle_fips_corrupt_kat="mldsa"'`, which no cargo feature sets; see the
/// `bouncycastle-fips` crate docs, "Inducing a self-test failure"), where one bit of the
/// signature is wrong, so that the self-test fails as it would on a fault in the implementation.
#[cfg(not(bouncycastle_fips_corrupt_kat = "mldsa"))]
static SELF_TEST_KAT: &Kat = &crate::mldsa_common::self_test_kat::SELF_TEST_KAT;
#[cfg(bouncycastle_fips_corrupt_kat = "mldsa")]
static SELF_TEST_KAT: &Kat = &{
    let mut kat = crate::mldsa_common::self_test_kat::KAT;
    kat.sig[0] ^= 0x01;
    kat
};

/// Runs this implementation's ML-DSA self-test: key generation, deterministic signature generation,
/// on a case whose signing takes each check of the rejection sampling loop, and signature
/// verification, on ML-DSA-44, each against a compiled-in known answer, and the verification of two
/// signatures that must be rejected (that one with a bit changed, and one with 𝐳 out of range),
/// after the SHA-3 self-test if that has not passed. If it has not run when ML-DSA is first used
/// through this module, that use runs it. It may be run again at any time; once it has passed,
/// ML-DSA stays available while it runs again.
///
/// An application that wants every self-test run up front, rather than on first use, calls this
/// through `bouncycastle_fips::power_on_self_tests()`, which also runs the other algorithms'
/// self-tests.
///
/// # Errors
/// * The SHA-3 self-test's error, naming that algorithm, if it had not passed and fails now.
///   The module is then in the error state.
/// * [`SelfTestError::KnownAnswerMismatch`] if a key or a signature differs, a signature does
///   not verify, or the one that must be rejected is accepted. The module is then in the error
///   state, and every self-tested algorithm in [`SelfTestStatus::Failed`], until the program
///   restarts.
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
/// use bouncycastle_pqc::mldsa::{self_test, self_test_status};
///
/// self_test().expect("the ML-DSA self-test passes");
/// assert_eq!(self_test_status(), SelfTestStatus::Passed);
/// ```
pub fn self_test() -> Result<(), SelfTestError> {
    self_test_gate::run_self_test(&STATUS, || kat_matches(opaque(SELF_TEST_KAT)))
}

/// Where this implementation's ML-DSA self-test stands. ML-DSA through this module can be used
/// only in [`SelfTestStatus::Passed`], which a re-run of a passed self-test keeps reading while
/// it runs. [`SelfTestStatus::Failed`] once any self-tested algorithm has failed, not only
/// ML-DSA.
pub fn self_test_status() -> SelfTestStatus {
    STATUS.get()
}

/// The gate of every ML-DSA and HashML-DSA service of this module (key generation, the key-pair
/// check, signing and verifying, the making of a signer, a verifier, a message representative
/// builder or an expanded key, the decoding of a private key and the deriving of a public key
/// from one), on every parameter set. The KAT does not come through here, so the run this
/// starts never re-enters it.
#[inline(always)]
pub(in crate::mldsa) fn require_passed() -> Result<(), SignatureError> {
    self_test_gate::require_passed(&STATUS, self_test)
}

/// [`require_passed`] for a function that returns no `Result`.
///
/// # Panics
/// If the gate refuses, saying why.
#[inline(always)]
pub(in crate::mldsa) fn assert_passed() {
    if let Err(e) = require_passed() {
        self_test_gate::refuse(SERVICE, e)
    }
}

/// The name of the service in a panic.
const SERVICE: &str = "ML-DSA";

/// What a private key's decoder, which returns a message and no status, reports when the gate
/// refuses.
pub(in crate::mldsa) const NOT_OPERATIONAL: &str = "ML-DSA cannot be used: its FIPS 140-3 \
     self-test has not passed, the module is in the error state, or its pre-operational \
     self-tests have not passed";

/// The check a signer or verifier makes before it takes data, so that one that exists when the
/// module enters the error state stops.
///
/// # Panics
/// In the error state: `do_update` returns no `Result`.
#[inline(always)]
pub(in crate::mldsa) fn assert_operational() {
    bouncycastle_core::fips::assert_operational(SelfTestedAlgorithm::MLDSA);
}

/// The gate a private key passes before it or its seed is written out: the module-wide one,
/// and not the ML-DSA self-test, since writing out what the key holds signs nothing. A plaintext
/// private key is data output (AS03.07, quoted in the `bouncycastle-fips` crate docs).
///
/// # Panics
/// If the gate refuses.
#[inline(always)]
pub(in crate::mldsa) fn assert_encodable() {
    bouncycastle_digest::integrity::require_module_gate(SERVICE);
}

/// The pair-wise consistency test on a key pair key generation has just made: `Ok` if `pk`
/// verifies a signature `sk` makes. Otherwise the module enters the error state, naming this
/// implementation, and the pair must not be used.
fn pairwise_consistency_test<P: MLDSAParams>(
    pk: &MLDSAPublicKey<P>,
    sk: &MLDSAPrivateKey<P>,
) -> Result<(), SignatureError> {
    #[cfg(test)]
    tests::PCT_RUNS.with(|runs| runs.set(runs.get() + 1));
    if P::signs_and_verifies(pk, sk, CrateOnly) {
        Ok(())
    } else {
        enter_error_state(SelfTestedAlgorithm::MLDSA);
        Err(SignatureError::ConsistencyCheckFailed)
    }
}

/// Key generation's last step: the pair-wise consistency test on the pair it made. On a failure
/// both keys are zeroized, so that the pair is never the caller's.
pub(in crate::mldsa) fn accept_generated<P: MLDSAParams>(
    pk: &mut MLDSAPublicKey<P>,
    sk: &mut MLDSAPrivateKey<P>,
) -> Result<(), SignatureError> {
    let tested = pairwise_consistency_test(pk, sk);
    if tested.is_err() {
        pk.clear();
        sk.clear();
    }
    tested
}

/// Whether `pk` verifies (Algorithm 8) the signature `sk` makes (Algorithm 7, with 𝑟𝑛𝑑 of zeros)
/// of the pair-wise consistency test's message: what [`MLDSAParams::signs_and_verifies`] runs
/// with the signature length of its parameter set.
pub(in crate::mldsa) fn signs_and_verifies<P, const SIG_LEN: usize>(
    pk: &MLDSAPublicKey<P>,
    sk: &MLDSAPrivateKey<P>,
) -> bool
where
    P: SignatureLen<SIG_LEN>,
{
    let mut sig = [0u8; SIG_LEN];
    pct_signs::<P, SIG_LEN>(sk, &mut sig) && pct_verifies::<P, SIG_LEN>(pk, &sig)
}

/// The signature of [`signs_and_verifies`], over 𝜇 of the private key's `tr`.
// Neither half is inlined: the two frames then follow one another, and the test's stack is the
// deeper of them and not their sum.
#[inline(never)]
fn pct_signs<P, const SIG_LEN: usize>(sk: &MLDSAPrivateKey<P>, sig: &mut [u8; SIG_LEN]) -> bool
where
    P: SignatureLen<SIG_LEN>,
{
    let Some(mu) = pct_mu(sk.tr()) else {
        return false;
    };
    sk.sign_mu_below_gate_out(&mu, &[0u8; MLDSA_RND_LEN], sig).is_ok()
}

/// The verification of [`signs_and_verifies`], over 𝜇 of the hash of the public key itself.
#[inline(never)]
fn pct_verifies<P, const SIG_LEN: usize>(pk: &MLDSAPublicKey<P>, sig: &[u8; SIG_LEN]) -> bool
where
    P: SignatureLen<SIG_LEN>,
{
    let Some(mu) = pct_mu(pk.tr()) else {
        return false;
    };
    pk.verify_mu_below_gate(&mu, sig).is_ok()
}

type P44 = MLDSA44Params;

/// [`self_test`]'s known-answer test over the given answers: `true` only if every check produces
/// its answer. Separate from the run so that the unit tests can check that a wrong answer fails
/// without putting the test process in the error state.
fn kat_matches(kat: &Kat) -> bool {
    // `&&` stops at the first failure, which is all the result reports.
    keygen_matches(kat) && decoded_keys_match(kat) && expanded_keys_match(kat)
}

/// The vector's seed 𝜉, typed as key generation asks.
fn kat_seed(kat: &Kat) -> Option<KeyMaterial<32>> {
    let mut seed = KeyMaterial::<32>::from_bytes(&kat.seed).ok()?;
    do_hazardous_operations(&mut seed, |seed| {
        seed.set_key_type(KeyType::Seed)?;
        seed.set_security_strength(SecurityStrength::_256bit)
    })
    .ok()?;
    Some(seed)
}

/// The key pair of the vector's seed, by `fill`, into keys the caller holds.
fn kat_pair(kat: &Kat, pk: &mut MLDSAPublicKey<P44>, sk: &mut MLDSAPrivateKey<P44>) -> bool {
    let Some(seed) = kat_seed(kat) else {
        return false;
    };
    sk.fill(&seed, pk);
    true
}

/// FIPS 204, Algorithm 6 (ML-DSA.KeyGen_internal): the private key of 𝜉 is `kat.sk`, which
/// holds `tr`, the hash of the public key, and the public key is `kat.pk`.
// The three checks are never inlined, so that their frames follow one another and the
// self-test's stack is the deepest of them, not their sum.
#[inline(never)]
fn keygen_matches(kat: &Kat) -> bool {
    let mut pk = MLDSAPublicKey::<P44>::zeroized();
    let mut sk = MLDSAPrivateKey::<P44>::zeroized();
    kat_pair(kat, &mut pk, &mut sk) && encode_to_the_answers(kat, &pk, &sk)
}

/// Whether the pair encodes as `kat.sk` and `kat.pk`. Its own frame: the encodings are not on
/// the stack while the pair is generated.
#[inline(never)]
fn encode_to_the_answers(kat: &Kat, pk: &MLDSAPublicKey<P44>, sk: &MLDSAPrivateKey<P44>) -> bool {
    let mut encoded_pk = [0u8; PK_LEN];
    pk.pk_encode_out(&mut encoded_pk);
    encodes_to_the_answer(kat, sk) && encoded_pk == kat.pk
}

/// Whether the private key encodes as `kat.sk`.
#[inline(never)]
fn encodes_to_the_answer(kat: &Kat, sk: &MLDSAPrivateKey<P44>) -> bool {
    let mut encoded_sk = [0u8; SK_LEN];
    sk.sk_encode_out(&mut encoded_sk);
    encoded_sk == kat.sk
}

/// Algorithms 7 and 8 with the keys as a caller imports them: the private key decoded from `kat.sk`
/// encodes as it again and signs `kat.m_prime` to `kat.sig`, which the public key decoded from
/// `kat.pk` accepts, and refuses with a bit changed.
#[inline(never)]
fn decoded_keys_match(kat: &Kat) -> bool {
    let mut sig = [0u8; SIG_LEN];
    decoded_key_signs(kat, &mut sig) && decoded_key_verifies(kat, &mut sig)
}

/// The signing half of [`decoded_keys_match`], which leaves the signature in `sig`. Neither
/// half is inlined: one key and its frames are on the stack at a time.
#[inline(never)]
fn decoded_key_signs(kat: &Kat, sig: &mut [u8; SIG_LEN]) -> bool {
    let Ok(sk) = MLDSAPrivateKey::<P44>::sk_decode_below_gate(&kat.sk) else {
        return false;
    };
    // The decoded key is the one that was encoded: 𝐬2 hardly enters a signature, which is the
    // same under most other values of it.
    encodes_to_the_answer(kat, &sk) && signs_to_the_answer(kat, &sk, sig)
}

/// The verifying half of [`decoded_keys_match`].
#[inline(never)]
fn decoded_key_verifies(kat: &Kat, sig: &mut [u8; SIG_LEN]) -> bool {
    let pk = MLDSAPublicKey::<P44>::pk_decode(&kat.pk);
    verifies_and_rejects(kat, pk.tr(), sig, |mu, sig| pk.verify_mu_below_gate(mu, sig).is_ok())
}

/// Algorithms 7 and 8 again with the expanded keys, over the pair key generation makes of
/// `kat.seed`: the expanded private key signs `kat.m_prime` to `kat.sig`, which the expanded
/// public key accepts, and refuses with a bit changed.
#[inline(never)]
fn expanded_keys_match(kat: &Kat) -> bool {
    let mut pk = MLDSAPublicKey::<P44>::zeroized();
    let mut sk = MLDSAPrivateKey::<P44>::zeroized();
    let mut sig = [0u8; SIG_LEN];
    kat_pair(kat, &mut pk, &mut sk)
        && expanded_key_signs(kat, &sk, &mut sig)
        && expanded_key_verifies(kat, &pk, &mut sig)
}

/// The signing half of [`expanded_keys_match`]. Neither half is inlined: one matrix is on the
/// stack at a time.
#[inline(never)]
fn expanded_key_signs(kat: &Kat, sk: &MLDSAPrivateKey<P44>, sig: &mut [u8; SIG_LEN]) -> bool {
    signs_to_the_answer(kat, &MLDSAPrivateKeyExpanded::expand_below_gate(sk), sig)
}

/// The verifying half of [`expanded_keys_match`].
#[inline(never)]
fn expanded_key_verifies(kat: &Kat, pk: &MLDSAPublicKey<P44>, sig: &mut [u8; SIG_LEN]) -> bool {
    let expanded = MLDSAPublicKeyExpanded::expand_below_gate(pk);
    verifies_and_rejects(kat, expanded.tr(), sig, |mu, sig| {
        expanded.verify_mu_below_gate(mu, sig).is_ok()
    })
}

/// FIPS 204, Algorithm 7 (ML-DSA.Sign_internal), deterministic: `sk` signs `kat.m_prime`, with
/// 𝑟𝑛𝑑 of 32 zero bytes, to `kat.sig`, which is left in `sig`.
fn signs_to_the_answer<SK>(kat: &Kat, sk: &SK, sig: &mut [u8; SIG_LEN]) -> bool
where
    SK: MLDSAPrivateKeyTrait<P44>,
{
    let mu = kat_mu(sk.tr(), &kat.m_prime);
    sk.sign_mu_below_gate_out(&mu, &[0u8; MLDSA_RND_LEN], sig).is_ok() && *sig == kat.sig
}

/// FIPS 204, Algorithm 8 (ML-DSA.Verify_internal): `verify`, of a key whose hash is `tr`,
/// accepts `sig` over `kat.m_prime`, and refuses it with one bit changed and
/// `kat.sig_z_out_of_range`. `sig` is handed back as it was given.
fn verifies_and_rejects(
    kat: &Kat,
    tr: &[u8; MLDSA_TR_LEN],
    sig: &mut [u8; SIG_LEN],
    verify: impl Fn(&[u8; 64], &[u8; SIG_LEN]) -> bool,
) -> bool {
    let mu = kat_mu(tr, &kat.m_prime);
    let accepted = verify(&mu, sig);
    // A bit of 𝑐̃: the signature decodes as before, so what refuses it is the comparison of
    // step 13.
    sig[0] ^= 0x01;
    let rejected = !verify(&mu, sig);
    sig[0] ^= 0x01;
    // And one that only step 13's ‖𝐳‖∞ < 𝛾1 − 𝛽 refuses.
    accepted && rejected && !verify(&mu, &kat.sig_z_out_of_range)
}

// None of these fails STATUS or enters the module error state, except in a child process; the
// `mldsa_fips_*` integration tests have the rest.
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::mldsa::mldsa::{MLDSA, MLDSATrait};
    use crate::mldsa::params::{MLDSA65Params, MLDSA87Params};
    use crate::mldsa_common::rejection_counts::{counted, without_the_z_check};
    use crate::mldsa_common::self_test_kat::KAT;
    use bouncycastle_core::fips::error_state;
    use bouncycastle_core::hazmat::FixedSeedRNG;
    use bouncycastle_core::signature_key::{
        DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey,
    };
    use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey};
    use core::cell::Cell;
    use std::string::String;

    type Key = MLDSAPrivateKey<P44>;

    #[test]
    fn the_known_answers_pass() {
        assert!(kat_matches(&KAT));
        assert!(keygen_matches(&KAT) && decoded_keys_match(&KAT) && expanded_keys_match(&KAT));
    }

    // Each check rejects a flipped bit in every byte of what it reads, so no byte is dead
    // weight, and `kat_matches` fails if any one check does.
    #[test]
    fn every_changed_byte_fails() {
        let keygen = |kat: &mut Kat, i| flip(&mut [&mut kat.seed, &mut kat.sk, &mut kat.pk], i);
        for i in (0..32 + SK_LEN + PK_LEN).step_by(quick(97)) {
            let mut bad = KAT;
            keygen(&mut bad, i);
            assert!(!keygen_matches(&bad), "keyGen byte {i}");
        }
        // The private key, the message, the signature and the public key. Of the private key,
        // 𝜌, 𝐾, `tr` and 𝐬1 a byte at a time, and 𝐭0 with its first two polynomials exchanged.
        // 𝐬2 is left out: it enters a signature only through the low bits of 𝐰 − 𝑐𝐬2, and this
        // one is the same under most other values of it. Its bytes are compared above.
        let decoded = |kat: &mut Kat, i| {
            flip(&mut [&mut kat.sk, &mut kat.m_prime, &mut kat.sig, &mut kat.pk], i)
        };
        let (s2, t0) = (128 + 4 * 96, 128 + 8 * 96);
        for i in (0..s2).chain(SK_LEN..SK_LEN + 32 + SIG_LEN + PK_LEN).step_by(quick(127)) {
            let mut bad = KAT;
            decoded(&mut bad, i);
            assert!(!decoded_keys_match(&bad), "decoded keys byte {i}");
        }
        let mut bad = KAT;
        bad.sk[t0..t0 + 2 * 416].rotate_left(416);
        assert!(!decoded_keys_match(&bad), "t0");
        // The expanded keys' check reads the seed, the message and the signature.
        let expanded =
            |kat: &mut Kat, i| flip(&mut [&mut kat.seed, &mut kat.m_prime, &mut kat.sig], i);
        for i in (0..64 + SIG_LEN).step_by(quick(127)) {
            let mut bad = KAT;
            expanded(&mut bad, i);
            assert!(!expanded_keys_match(&bad), "expanded keys byte {i}");
        }
        // A check that fails fails the whole, whichever it is.
        let (mut a, mut b, mut c) = (KAT, KAT, KAT);
        a.seed[0] ^= 1;
        b.m_prime[0] ^= 1;
        c.pk[PK_LEN - 1] ^= 1;
        assert!(decoded_keys_match(&a) && keygen_matches(&b) && expanded_keys_match(&c));
        for bad in [a, b, c] {
            assert!(!kat_matches(&bad));
        }
    }

    // What IG 10.3.A Note23 asks of the signing vector, counted in this module's own loop: the
    // signature takes five rounds, and each of the four checks ends one of the first four. The
    // plain key and the expanded key run the same loop.
    #[test]
    fn the_signature_takes_every_rejection_check() {
        let sk = Key::sk_decode_below_gate(&KAT.sk).unwrap();
        let mut sig = [0u8; SIG_LEN];
        let (signed, counts) = counted(|| signs_to_the_answer(&KAT, &sk, &mut sig));
        assert!(signed);
        assert_eq!(counts, [5, 1, 1, 1, 1], "rounds, and those rejected on z, r0, ct0, the hint");
        let expanded = MLDSAPrivateKeyExpanded::expand_below_gate(&sk);
        let (signed, counts) = counted(|| signs_to_the_answer(&KAT, &expanded, &mut sig));
        assert!(signed);
        assert_eq!(counts, [5, 1, 1, 1, 1]);
    }

    // The signature verification must refuse for its 𝐳 is what this module's signing had in
    // the round its check on 𝐳 rejected, the first: with that check rejecting nothing, signing
    // returns it from that round.
    #[test]
    fn the_out_of_range_signature_is_signing_s_rejected_candidate() {
        let sk = Key::sk_decode_below_gate(&KAT.sk).unwrap();
        let mu = kat_mu(sk.tr(), &KAT.m_prime);
        let mut sig = [0u8; SIG_LEN];
        let (signed, counts) = counted(|| {
            without_the_z_check(|| sk.sign_mu_below_gate_out(&mu, &[0u8; MLDSA_RND_LEN], &mut sig))
        });
        assert!(signed.is_ok());
        assert_eq!(counts, [1, 0, 0, 0, 0], "the first round, which no other check rejects");
        assert_eq!(sig, KAT.sig_z_out_of_range);
        assert_ne!(sig, KAT.sig);
    }

    // The verification checks tell signatures apart: not under another key, over another
    // message, or with any one bit changed, here one in each byte (in every 127th with debug
    // assertions on); and a verifier that accepted everything would fail them.
    #[test]
    fn the_verification_checks_tell_signatures_apart() {
        let mut sig = KAT.sig;
        assert!(decoded_key_verifies(&KAT, &mut sig));
        assert_eq!(sig, KAT.sig, "the signature is handed back as it was given");
        let (mut pk, mut sk) = (MLDSAPublicKey::<P44>::zeroized(), Key::zeroized());
        assert!(kat_pair(&KAT, &mut pk, &mut sk));
        assert!(expanded_key_verifies(&KAT, &pk, &mut sig));
        assert_eq!(sig, KAT.sig);

        let mut other_msg = KAT;
        other_msg.m_prime[0] ^= 1;
        assert!(!decoded_key_verifies(&other_msg, &mut sig));
        assert!(!expanded_key_verifies(&other_msg, &pk, &mut sig));
        let mut other_key = KAT;
        other_key.pk[PK_LEN - 1] ^= 1;
        assert!(!decoded_key_verifies(&other_key, &mut sig));
        let other = Key::from_seed(&seed()).unwrap().0;
        assert!(!expanded_key_verifies(&KAT, &other, &mut sig));
        for i in (0..SIG_LEN).step_by(quick(127)) {
            let mut bad = KAT.sig;
            bad[i] ^= 0x80;
            assert!(!decoded_key_verifies(&KAT, &mut bad), "signature byte {i}");
            assert!(!expanded_key_verifies(&KAT, &pk, &mut bad), "signature byte {i}");
        }

        let tr = crate::mldsa::MLDSAPublicKeyTrait::compute_tr(&pk);
        assert!(verifies_and_rejects(&KAT, &tr, &mut sig, |mu, sig| {
            pk.verify_mu_below_gate(mu, sig).is_ok()
        }));
        assert!(!verifies_and_rejects(&KAT, &tr, &mut sig, |_, _| true), "accepts everything");
        assert!(!verifies_and_rejects(&KAT, &tr, &mut sig, |_, _| false));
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
    // parameter set; what imports a key, derives from one or only uses one does not.
    #[test]
    fn every_key_generation_runs_the_consistency_test() {
        fn generations<Q: MLDSAParams>() {
            type K<Q> = MLDSAPrivateKey<Q>;
            let keys = || (MLDSAPublicKey::<Q>::zeroized(), K::<Q>::zeroized());
            runs("keygen", 1, || MLDSA::<Q>::keygen(&mut rng()).unwrap());
            runs("keygen_out", 1, || {
                let (mut pk, mut sk) = keys();
                MLDSA::<Q>::keygen_out(&mut rng(), &mut pk, &mut sk).unwrap()
            });
            runs("keygen_from_seed", 1, || MLDSA::<Q>::keygen_from_seed(&seed()).unwrap());
            runs("keygen_from_seed_out", 1, || {
                let (mut pk, mut sk) = keys();
                MLDSA::<Q>::keygen_from_seed_out(&seed(), &mut pk, &mut sk).unwrap()
            });
            runs("generate", 1, || K::<Q>::generate(&mut rng()).unwrap());
            runs("generate_out", 1, || {
                K::<Q>::generate_out(&mut rng(), &mut K::<Q>::zeroized()).unwrap()
            });
            runs("from_seed", 1, || K::<Q>::from_seed(&seed()).unwrap());
            runs("from_seed_out", 1, || {
                K::<Q>::from_seed_out(&seed(), &mut K::<Q>::zeroized()).unwrap()
            });
        }
        generations::<MLDSA44Params>();
        generations::<MLDSA65Params>();
        generations::<MLDSA87Params>();

        let (pk, sk) = Key::from_seed(&seed()).unwrap();
        let encoded: [u8; SK_LEN] = sk.encode();
        runs("from_bytes", 0, || Key::from_bytes(&encoded).unwrap());
        runs("keygen_from_seed_and_encoded", 0, || {
            MLDSA::<P44>::keygen_from_seed_and_encoded(&seed(), &encoded).unwrap()
        });
        runs("keypair_consistency_check", 0, || {
            MLDSA::<P44>::keypair_consistency_check(&pk, &sk).unwrap()
        });
        runs("pub_key", 0, || sk.pub_key().unwrap());
        runs("derive_pk", 0, || sk.derive_pk());
        runs("expand", 0, || {
            let _ = MLDSAPrivateKeyExpanded::from(&sk);
            let _ = MLDSAPublicKeyExpanded::from(&pk);
        });
        runs("clone", 0, || sk.clone());
        let sig: [u8; SIG_LEN] = runs("sign", 0, || sk.sign(b"msg", b"", &mut rng()).unwrap());
        runs("sign_deterministic", 0, || {
            let _: [u8; SIG_LEN] = sk.sign_deterministic(b"msg", b"").unwrap();
        });
        runs("verify", 0, || pk.verify(b"msg", b"", &sig).unwrap());
    }

    fn rng() -> FixedSeedRNG<[u8; 64]> {
        let mut rng = FixedSeedRNG::new([0x5a; 64]);
        rng.set_security_strength(SecurityStrength::_256bit);
        rng
    }

    fn seed() -> KeyMaterial<32> {
        let mut seed = KeyMaterial::<32>::from_bytes_as_type(&[0xa5; 32], KeyType::Seed).unwrap();
        seed.set_security_strength(SecurityStrength::_256bit).unwrap();
        seed
    }

    /// A public key and a private key of different seeds.
    fn mismatched() -> (MLDSAPublicKey<P44>, Key) {
        let (_, sk) = Key::from_seed(&seed()).unwrap();
        let (mut pk, mut other) = (MLDSAPublicKey::<P44>::zeroized(), Key::zeroized());
        assert!(kat_pair(&KAT, &mut pk, &mut other));
        (pk, sk)
    }

    // The test's comparison accepts the pair key generation makes, on each parameter set, and
    // refuses a private key with another's public key. The comparison alone: `accept_generated`,
    // which also enters the error state, is in the child test below.
    #[test]
    fn the_consistency_check_tells_pairs_apart() {
        fn agrees<Q: MLDSAParams>() {
            let (pk, sk) = MLDSAPrivateKey::<Q>::from_seed(&seed()).unwrap();
            assert!(Q::signs_and_verifies(&pk, &sk, CrateOnly), "{}", Q::ALG_NAME);
        }
        agrees::<MLDSA44Params>();
        agrees::<MLDSA65Params>();
        agrees::<MLDSA87Params>();
        let (pk, sk) = mismatched();
        assert!(!P44::signs_and_verifies(&pk, &sk, CrateOnly));
        // Each half fails alone: a key that cannot sign, and a signature the key did not make.
        let mut sig = [0u8; SIG_LEN];
        assert!(!pct_signs::<P44, SIG_LEN>(&Key::zeroized(), &mut sig));
        assert!(pct_signs::<P44, SIG_LEN>(&sk, &mut sig));
        assert!(!pct_verifies::<P44, SIG_LEN>(&pk, &sig));
        assert!(pct_verifies::<P44, SIG_LEN>(&sk.derive_pk(), &sig));
    }

    // The test signs through the message representative the public interface builds: its
    // signature is the deterministic signature of its message under an empty context.
    #[test]
    fn the_consistency_test_s_signature_is_the_public_interface_s() {
        let (pk, sk) = Key::from_seed(&seed()).unwrap();
        let mut sig = [0u8; SIG_LEN];
        assert!(pct_signs::<P44, SIG_LEN>(&sk, &mut sig));
        let signed: [u8; SIG_LEN] = sk.sign_deterministic(&self_test_gate::PCT_MSG, b"").unwrap();
        assert_eq!(sig, signed);
        pk.verify(&self_test_gate::PCT_MSG, b"", &sig).unwrap();
    }

    #[test]
    fn a_failed_pct_in_key_generation_enters_the_error_state() {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "mldsa::self_test::tests::child_a_failed_pct_enters_the_error_state",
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
        assert_eq!(accept_generated(&mut pk, &mut sk), Err(SignatureError::ConsistencyCheckFailed));
        assert!(sk == Key::zeroized(), "the refused private key is zeroized");
        assert_eq!(PublicKey::<PK_LEN>::encode(&pk), [0u8; PK_LEN], "and the public key");
        assert_eq!(error_state(), Some(SelfTestedAlgorithm::MLDSA));
        assert_eq!(self_test_status(), SelfTestStatus::Failed);
        assert_eq!(
            Key::generate(&mut rng()).err(),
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
