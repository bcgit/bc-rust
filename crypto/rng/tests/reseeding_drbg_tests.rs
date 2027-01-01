//! `ReseedingDRBG` over a scripted `EntropySource`: against the same calls made by hand on the DRBG
//! it holds, for every DRBG of the crate; what it asks its source for and when; and what a source
//! that fails, or says what cannot be so, does to it. The prediction-resistance vectors are in
//! the `cavp_*_drbg.rs` files.

#[path = "reseeding_drbg_common/counted.rs"]
mod counted;

use bouncycastle_core::errors::{EntropySourceError, RNGError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterial256, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{
    CTRDRBG_AES128, CTRDRBG_AES128_NoDF, CTRDRBG_AES192, CTRDRBG_AES192_NoDF, CTRDRBG_AES256,
    CTRDRBG_AES256_NoDF, EntropySource, EntropySupplied, HMACDRBG_SHA256, HMACDRBG_SHA512,
    HashDRBG_SHA256, HashDRBG_SHA512, ReseedPolicy, ReseedingDRBG, SP800_90A_DRBG,
};
use core::num::NonZeroU64;
use counted::{Counted, INSTANTIATED};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

/// What the source does at one call; once the script has run out, [`Answer::Supply`].
enum Answer {
    Supply,
    /// Half of the bytes, and then this error.
    Error(EntropySourceError),
    /// All of the bytes, and then this in place of the truth.
    Claim(EntropySupplied),
    /// The truth but for the bytes, of which it writes none.
    WriteNothing,
}

struct Script {
    answers: VecDeque<Answer>,
    /// `min_entropy_bits` and `out.len()` of each call.
    calls: Vec<(usize, usize)>,
    /// The calls that succeeded, which number the bytes given.
    supplied: u8,
    bits_per_byte: usize,
    prediction_resistant: bool,
    full_entropy: bool,
}

/// A source whose script the test can change, and read, while a DRBG holds it.
#[derive(Clone)]
struct Scripted(Rc<RefCell<Script>>);

impl Scripted {
    /// Of full entropy and prediction resistant.
    fn new() -> Self {
        Self(Rc::new(RefCell::new(Script {
            answers: VecDeque::new(),
            calls: Vec::new(),
            supplied: 0,
            bits_per_byte: 8,
            prediction_resistant: true,
            full_entropy: true,
        })))
    }

    fn then(&self, answer: Answer) {
        self.0.borrow_mut().answers.push_back(answer);
    }

    fn calls(&self) -> Vec<(usize, usize)> {
        self.0.borrow().calls.clone()
    }
}

/// The bytes of the `n`th successful call, the first being 0.
fn entropy(n: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(7) ^ n.wrapping_mul(0x35) ^ 0xA5).collect()
}

impl EntropySource for Scripted {
    fn get_entropy_out(
        &mut self,
        min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        let mut script = self.0.borrow_mut();
        script.calls.push((min_entropy_bits, out.len()));
        let len = min_entropy_bits.div_ceil(script.bits_per_byte);
        if len > out.len() {
            return Err(EntropySourceError::OutputBufferTooSmall(len));
        }
        let bytes = entropy(script.supplied, len);
        let truth = EntropySupplied { len, entropy_bits: script.bits_per_byte * len };
        match script.answers.pop_front().unwrap_or(Answer::Supply) {
            Answer::Supply => {
                out[..len].copy_from_slice(&bytes);
                script.supplied += 1;
                Ok(truth)
            }
            Answer::Error(e) => {
                out[..len / 2].copy_from_slice(&bytes[..len / 2]);
                Err(e)
            }
            Answer::Claim(claim) => {
                out[..len].copy_from_slice(&bytes);
                Ok(claim)
            }
            Answer::WriteNothing => Ok(truth),
        }
    }

    fn is_prediction_resistant(&self) -> bool {
        self.0.borrow().prediction_resistant
    }

    fn is_full_entropy(&self) -> bool {
        self.0.borrow().full_entropy
    }
}

const PS: &[u8] = b"a personalization string";

fn every(n: u64) -> ReseedPolicy {
    ReseedPolicy::EveryRequests(NonZeroU64::new(n).unwrap())
}

fn seed(bytes: &[u8]) -> KeyMaterial<128> {
    KeyMaterial::from_bytes_as_type(bytes, KeyType::Seed).unwrap()
}

/// `D` seeded by hand from the source's first answer.
fn by_hand<D: SP800_90A_DRBG + NewUninitialized>(ps: &[u8]) -> D {
    let mut drbg = D::new_uninitialized();
    let no_nonce = KeyMaterial256::new();
    let first = seed(&entropy(0, instantiate_len::<D>()));
    drbg.instantiate(false, first, &no_nonce, ps, D::MAX_SECURITY_STRENGTH).unwrap();
    drbg
}

fn instantiate_len<D: SP800_90A_DRBG>() -> usize {
    D::FULL_ENTROPY_SEED_LEN.unwrap_or(D::MAX_SECURITY_STRENGTH.as_int() as usize * 3 / 16)
}

fn reseed_len<D: SP800_90A_DRBG>() -> usize {
    D::FULL_ENTROPY_SEED_LEN.unwrap_or(D::MAX_SECURITY_STRENGTH.as_int() as usize / 8)
}

fn generate<D: SP800_90A_DRBG>(drbg: &mut D, additional_input: &[u8]) -> [u8; 80] {
    let mut out = [0xEE; 80];
    assert_eq!(drbg.generate_out(additional_input, &mut out), Ok(80));
    out
}

fn request<D: SP800_90A_DRBG + NewUninitialized, E: EntropySource, const N: usize>(
    drbg: &mut ReseedingDRBG<D, E, N>,
    additional_input: &[u8],
) -> [u8; 80] {
    let mut out = [0xEE; 80];
    assert_eq!(drbg.generate_out(additional_input, &mut out), Ok(80));
    out
}

/// Calls `$check::<D>()` for every DRBG of the crate.
macro_rules! for_every_drbg {
    ($check:ident) => {
        $check::<HashDRBG_SHA256>();
        $check::<HashDRBG_SHA512>();
        $check::<HMACDRBG_SHA256>();
        $check::<HMACDRBG_SHA512>();
        $check::<CTRDRBG_AES128>();
        $check::<CTRDRBG_AES192>();
        $check::<CTRDRBG_AES256>();
        $check::<CTRDRBG_AES128_NoDF>();
        $check::<CTRDRBG_AES192_NoDF>();
        $check::<CTRDRBG_AES256_NoDF>();
    };
}

/// What the source is asked for: 3/2 of the strength and then the strength, with the whole buffer
/// to put it in, or of a DRBG that takes full entropy alone exactly its seed.
fn asked<D: SP800_90A_DRBG>(reseeds: usize) -> Vec<(usize, usize)> {
    let strength = D::MAX_SECURITY_STRENGTH.as_int() as usize;
    let (first, then) = match D::FULL_ENTROPY_SEED_LEN {
        Some(len) => ((8 * len, len), (8 * len, len)),
        None => ((strength * 3 / 2, 128), (strength, 128)),
    };
    core::iter::once(first).chain(core::iter::repeat_n(then, reseeds)).collect()
}

fn same_as_by_hand<D: SP800_90A_DRBG + NewUninitialized>() {
    let source = Scripted::new();
    let mut drbg = ReseedingDRBG::<D, _>::new(source.clone(), PS, every(2)).unwrap();
    let mut hand = by_hand::<D>(PS);
    assert_eq!(drbg.security_strength(), D::MAX_SECURITY_STRENGTH);

    // Two requests, and the third after a reseed that takes its additional input.
    assert_eq!(request(&mut drbg, b"one"), generate(&mut hand, b"one"));
    assert_eq!(request(&mut drbg, b""), generate(&mut hand, b""));
    assert_eq!(source.calls(), asked::<D>(0));
    hand.reseed(&seed(&entropy(1, reseed_len::<D>())), b"three").unwrap();
    assert_eq!(request(&mut drbg, b"three"), generate(&mut hand, b""));
    assert_eq!(source.calls(), asked::<D>(1));

    // A reseed on demand starts the count again.
    drbg.reseed_now(b"now").unwrap();
    hand.reseed(&seed(&entropy(2, reseed_len::<D>())), b"now").unwrap();
    assert_eq!(request(&mut drbg, b"four"), generate(&mut hand, b"four"));
    assert_eq!(request(&mut drbg, b"five"), generate(&mut hand, b"five"));
    assert_eq!(source.calls(), asked::<D>(2));
    hand.reseed(&seed(&entropy(3, reseed_len::<D>())), b"six").unwrap();
    assert_eq!(request(&mut drbg, b"six"), generate(&mut hand, b""));
    assert_eq!(source.calls(), asked::<D>(3));
}

#[test]
fn every_drbg_gives_what_the_same_calls_by_hand_give() {
    for_every_drbg!(same_as_by_hand);
}

fn prediction_resistance<D: SP800_90A_DRBG + NewUninitialized>() {
    let source = Scripted::new();
    let policy = ReseedPolicy::PredictionResistance;
    let mut drbg = ReseedingDRBG::<D, _>::new(source.clone(), PS, policy).unwrap();
    let mut hand = by_hand::<D>(PS);
    for (n, additional_input) in [(1, &b"one"[..]), (2, b""), (3, b"three")] {
        hand.reseed(&seed(&entropy(n, reseed_len::<D>())), additional_input).unwrap();
        assert_eq!(request(&mut drbg, additional_input), generate(&mut hand, b""));
        assert_eq!(source.calls(), asked::<D>(n as usize));
    }
}

#[test]
fn prediction_resistance_reseeds_before_every_request() {
    for_every_drbg!(prediction_resistance);
}

/// The `RNG` methods give the additional inputs the DRBG's own do.
fn rng_methods<D: SP800_90A_DRBG + NewUninitialized + RNG>() {
    let mut drbg =
        ReseedingDRBG::<D, _>::new(Scripted::new(), b"", ReseedPolicy::EndOfSeedLife).unwrap();
    let mut hand = by_hand::<D>(b"");
    let drbg: &mut dyn RNG = &mut drbg;
    assert_eq!(drbg.security_strength(), hand.security_strength());
    assert_eq!(drbg.next_int(), hand.next_int());
    let (mut a, mut b) = ([1u8; 33], [2u8; 33]);
    assert_eq!(drbg.next_bytes_out(&mut a), Ok(33));
    assert_eq!(hand.next_bytes_out(&mut b), Ok(33));
    assert_eq!(a, b);
    let (mut a, mut b) = (KeyMaterial256::new(), KeyMaterial256::new());
    assert_eq!(drbg.fill_keymaterial_out(&mut a), Ok(32));
    assert_eq!(hand.fill_keymaterial_out(&mut b), Ok(32));
    assert!(a.equals(&b));
    assert_eq!(a.key_type(), b.key_type());
    assert_eq!(a.security_strength(), b.security_strength());
}

#[test]
fn it_is_an_rng_as_the_drbg_it_holds_is() {
    for_every_drbg!(rng_methods);
}

/// `D` with a seed life of three requests.
struct ShortLived<D>(D, u32);

impl<D: NewUninitialized> NewUninitialized for ShortLived<D> {
    fn new_uninitialized() -> Self {
        Self(D::new_uninitialized(), 0)
    }
}

impl<D: SP800_90A_DRBG> SP800_90A_DRBG for ShortLived<D> {
    const MAX_SECURITY_STRENGTH: SecurityStrength = D::MAX_SECURITY_STRENGTH;
    const FULL_ENTROPY_SEED_LEN: Option<usize> = D::FULL_ENTROPY_SEED_LEN;
    const MAX_BYTES_PER_REQUEST: u64 = D::MAX_BYTES_PER_REQUEST;
    const MAX_PERSONALIZATION_STRING_LEN: u64 = D::MAX_PERSONALIZATION_STRING_LEN;
    const MAX_ADDITIONAL_INPUT_LEN: u64 = D::MAX_ADDITIONAL_INPUT_LEN;

    fn instantiate(
        &mut self,
        prediction_resistance: bool,
        seed: impl KeyMaterialTrait,
        nonce: &impl KeyMaterialTrait,
        ps: &[u8],
        strength: SecurityStrength,
    ) -> Result<(), RNGError> {
        self.0.instantiate(prediction_resistance, seed, nonce, ps, strength)
    }

    fn reseed<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        seed: &K,
        ai: &[u8],
    ) -> Result<(), RNGError> {
        self.0.reseed(seed, ai)?;
        self.1 = 0;
        Ok(())
    }

    fn generate_out(&mut self, ai: &[u8], out: &mut [u8]) -> Result<usize, RNGError> {
        if self.1 == 3 {
            return Err(RNGError::ReseedRequired);
        }
        self.1 += 1;
        self.0.generate_out(ai, out)
    }

    fn generate_keymaterial_out<K: KeyMaterialTrait + ?Sized>(
        &mut self,
        ai: &[u8],
        out: &mut K,
    ) -> Result<usize, RNGError> {
        if self.1 == 3 {
            return Err(RNGError::ReseedRequired);
        }
        self.1 += 1;
        self.0.generate_keymaterial_out(ai, out)
    }
}

/// The end of the mechanism's seed life is seen whatever the policy, and its reseed takes the
/// request's additional input, once.
#[test]
fn the_end_of_the_seed_life_reseeds() {
    type D = HashDRBG_SHA256;
    for policy in [ReseedPolicy::EndOfSeedLife, every(100)] {
        let source = Scripted::new();
        source.0.borrow_mut().prediction_resistant = false;
        let mut drbg = ReseedingDRBG::<ShortLived<D>, _>::new(source.clone(), PS, policy).unwrap();
        let mut hand = by_hand::<D>(PS);
        for _ in 0..3 {
            assert_eq!(request(&mut drbg, b"ai"), generate(&mut hand, b"ai"));
        }
        assert_eq!(source.calls(), asked::<D>(0));

        // The source having nothing to give, the request fails and the next asks again.
        source.then(Answer::Error(EntropySourceError::Unavailable));
        let mut out = [0xEE; 80];
        let unavailable = Err(RNGError::EntropySourceError(EntropySourceError::Unavailable));
        assert_eq!(drbg.generate_out(b"ai", &mut out), unavailable);
        assert_eq!(out, [0; 80]);

        hand.reseed(&seed(&entropy(1, 16)), b"ai").unwrap();
        assert_eq!(request(&mut drbg, b"ai"), generate(&mut hand, b""));
        assert_eq!(request(&mut drbg, b"ai"), generate(&mut hand, b"ai"));
        assert_eq!(source.calls(), asked::<D>(2));

        // And through the key material form.
        drbg.generate_out(b"", &mut []).unwrap();
        hand.generate_out(b"", &mut []).unwrap();
        hand.reseed(&seed(&entropy(2, 16)), b"key").unwrap();
        let (mut a, mut b) = (KeyMaterial256::new(), KeyMaterial256::new());
        assert_eq!(drbg.generate_keymaterial_out(b"key", &mut a), Ok(32));
        assert_eq!(hand.generate_keymaterial_out(b"", &mut b), Ok(32));
        assert!(a.equals(&b));
        assert_eq!(source.calls(), asked::<D>(3));
    }
}

/// Every answer that is not enough entropy and ends the DRBG, with the error it gives. The
/// request is for 128 bits into a buffer of 128 bytes.
fn catastrophic_answers() -> Vec<(Answer, EntropySourceError)> {
    let claim = |len, entropy_bits| Answer::Claim(EntropySupplied { len, entropy_bits });
    vec![
        (
            Answer::Error(EntropySourceError::Failed("repetition count test")),
            EntropySourceError::Failed("repetition count test"),
        ),
        (Answer::Error(EntropySourceError::Insufficient), EntropySourceError::Insufficient),
        // Less entropy than was asked for, whatever the length.
        (claim(16, 127), EntropySourceError::Insufficient),
        (claim(128, 127), EntropySourceError::Insufficient),
        (claim(0, 0), EntropySourceError::Insufficient),
        // More than 8 bits a byte.
        (claim(16, 129), EntropySourceError::Insufficient),
        (claim(15, 128), EntropySourceError::Insufficient),
        (claim(0, 128), EntropySourceError::Insufficient),
        // More bytes than there is room for.
        (claim(129, 128), EntropySourceError::Insufficient),
        (claim(usize::MAX, 128), EntropySourceError::Insufficient),
        (Answer::WriteNothing, EntropySourceError::Insufficient),
    ]
}

/// The errors after which the DRBG may ask again.
fn retryable() -> [EntropySourceError; 3] {
    [
        EntropySourceError::Unavailable,
        EntropySourceError::OutputBufferTooSmall(129),
        EntropySourceError::Unsuitable("not now"),
    ]
}

/// Each way of asking a DRBG for something gives `expected`, and nothing in the output.
fn every_call_gives<D: SP800_90A_DRBG + NewUninitialized>(
    drbg: &mut ReseedingDRBG<D, Scripted>,
    expected: &EntropySourceError,
) {
    let expected = || RNGError::EntropySourceError(expected.clone());
    let mut out = [0xEE; 80];
    assert_eq!(drbg.generate_out(b"ai", &mut out), Err(expected()));
    assert_eq!(out, [0; 80]);
    out.fill(0xEE);
    assert_eq!(drbg.next_bytes_out(&mut out), Err(expected()));
    assert_eq!(out, [0; 80]);
    assert_eq!(drbg.next_int(), Err(expected()));
    let mut key =
        KeyMaterial256::from_bytes_as_type(&[0xEE; 32], KeyType::CryptographicRandom).unwrap();
    assert_eq!(drbg.fill_keymaterial_out(&mut key), Err(expected()));
    assert_eq!((key.key_len(), key.key_type()), (0, KeyType::Zeroized));
    assert_eq!(drbg.generate_keymaterial_out(b"", &mut key), Err(expected()));
    assert_eq!(drbg.reseed_now(b"ai"), Err(expected()));
}

fn a_failed_reseed<D: SP800_90A_DRBG + NewUninitialized>() {
    for policy in [every(1), ReseedPolicy::PredictionResistance] {
        let source = Scripted::new();
        let mut drbg = ReseedingDRBG::<D, _>::new(source.clone(), PS, policy).unwrap();
        let mut hand = by_hand::<D>(PS);
        let mut reseeds = 0;
        if policy == ReseedPolicy::PredictionResistance {
            reseeds = 1;
            hand.reseed(&seed(&entropy(1, reseed_len::<D>())), b"first").unwrap();
            assert_eq!(request(&mut drbg, b"first"), generate(&mut hand, b""));
        } else {
            assert_eq!(request(&mut drbg, b"first"), generate(&mut hand, b"first"));
        }

        // Each way of asking, each time with the source's error.
        for error in retryable() {
            let before = source.calls().len();
            (0..6).for_each(|_| source.then(Answer::Error(error.clone())));
            every_call_gives(&mut drbg, &error);
            assert_eq!(source.calls().len(), before + 6);
        }

        // The state is the one the failures found, and the same request now works.
        hand.reseed(&seed(&entropy(reseeds as u8 + 1, reseed_len::<D>())), b"ai").unwrap();
        assert_eq!(request(&mut drbg, b"ai"), generate(&mut hand, b""));
    }
}

#[test]
fn a_failed_reseed_gives_no_output_and_changes_nothing() {
    for_every_drbg!(a_failed_reseed);
}

/// SP 800-90A Rev. 1 Section 11.4.2. Whichever call meets the failure, the DRBG's state goes
/// with it, and every later call gives the same error without asking the source, whose next
/// answer would be good.
fn a_catastrophic_failure<D: SP800_90A_DRBG + NewUninitialized>() {
    type Call<D> = fn(&mut ReseedingDRBG<Counted<D>, Scripted>) -> Option<RNGError>;
    let calls: [Call<D>; 6] = [
        |drbg| drbg.reseed_now(b"").err(),
        |drbg| drbg.generate_out(b"", &mut [0; 16]).err(),
        |drbg| drbg.generate_keymaterial_out(b"", &mut KeyMaterial256::new()).err(),
        |drbg| drbg.next_int().err(),
        |drbg| drbg.next_bytes_out(&mut [0; 16]).err(),
        |drbg| drbg.fill_keymaterial_out(&mut KeyMaterial256::new()).err(),
    ];
    for policy in [every(1), ReseedPolicy::PredictionResistance] {
        for call in calls {
            let source = Scripted::new();
            let mut drbg = ReseedingDRBG::<Counted<D>, _>::new(source.clone(), PS, policy).unwrap();
            request(&mut drbg, b"");
            assert_eq!(INSTANTIATED.get(), 1);

            let error = EntropySourceError::Failed("a health test");
            source.then(Answer::Error(error.clone()));
            let asked = source.calls().len();
            assert_eq!(call(&mut drbg), Some(RNGError::EntropySourceError(error.clone())));
            assert_eq!(source.calls().len(), asked + 1);
            assert_eq!(INSTANTIATED.get(), 0);

            every_call_gives(&mut drbg, &error);
            // Over a limit too, and for nothing.
            let mut too_long = vec![0xEE; D::MAX_BYTES_PER_REQUEST as usize + 1];
            let refused = || Err(RNGError::EntropySourceError(error.clone()));
            assert_eq!(drbg.generate_out(b"", &mut too_long), refused());
            assert!(too_long.iter().all(|b| *b == 0));
            assert_eq!(drbg.generate_out(b"", &mut []), refused());
            assert_eq!(source.calls().len(), asked + 1);

            // A new one over the same source, corrected, works.
            let mut drbg = ReseedingDRBG::<Counted<D>, _>::new(source, PS, policy).unwrap();
            request(&mut drbg, b"");
        }
    }
}

#[test]
fn a_source_that_has_failed_ends_the_drbg() {
    for_every_drbg!(a_catastrophic_failure);
}

/// Before a reseed is due as after: it is the DRBG that has ended, not the reseed.
#[test]
fn a_drbg_that_has_ended_answers_no_request_it_could_have() {
    let source = Scripted::new();
    let policy = ReseedPolicy::EndOfSeedLife;
    let mut drbg = ReseedingDRBG::<HashDRBG_SHA512, _>::new(source.clone(), PS, policy).unwrap();
    request(&mut drbg, b"");
    source.then(Answer::WriteNothing);
    let insufficient = EntropySourceError::Insufficient;
    assert_eq!(drbg.reseed_now(b""), Err(RNGError::EntropySourceError(insufficient.clone())));
    every_call_gives(&mut drbg, &insufficient);
    assert_eq!(source.calls(), asked::<HashDRBG_SHA512>(1));
}

#[test]
fn every_short_answer_is_refused_and_ends_the_drbg() {
    type D = HashDRBG_SHA256;
    for (answer, error) in catastrophic_answers() {
        let source = Scripted::new();
        let mut drbg = ReseedingDRBG::<D, _>::new(source.clone(), PS, every(1)).unwrap();
        request(&mut drbg, b"");
        source.then(answer);
        every_call_gives(&mut drbg, &error);
        assert_eq!(source.calls(), asked::<D>(1));
    }

    // At 192 bits asked, a construction refuses what a reseed would take.
    for entropy_bits in [128, 191] {
        let source = Scripted::new();
        source.then(Answer::Claim(EntropySupplied { len: 24, entropy_bits }));
        let made = ReseedingDRBG::<D, _>::new(source, PS, every(1));
        let insufficient = RNGError::EntropySourceError(EntropySourceError::Insufficient);
        assert_eq!(made.err(), Some(insufficient));
    }
}

/// A seed is exactly the bytes the source says it wrote, all of them.
#[test]
fn the_length_the_source_gives_is_the_seeds() {
    let source = Scripted::new();
    source.then(Answer::Claim(EntropySupplied { len: 100, entropy_bits: 192 }));
    let mut drbg =
        ReseedingDRBG::<HashDRBG_SHA256, _>::new(source, PS, ReseedPolicy::EndOfSeedLife).unwrap();
    let mut bytes = entropy(0, 24);
    bytes.resize(100, 0);
    let mut hand = HashDRBG_SHA256::new_uninitialized();
    let strength = SecurityStrength::_128bit;
    hand.instantiate(false, seed(&bytes), &KeyMaterial256::new(), PS, strength).unwrap();
    assert_eq!(request(&mut drbg, b""), generate(&mut hand, b""));
}

#[test]
fn a_failed_construction_gives_the_sources_error() {
    for error in [|| EntropySourceError::Unavailable, || EntropySourceError::Failed("startup test")]
    {
        let source = Scripted::new();
        source.then(Answer::Error(error()));
        let policy = ReseedPolicy::EndOfSeedLife;
        let made = ReseedingDRBG::<HMACDRBG_SHA512, _>::new(source.clone(), PS, policy);
        assert_eq!(made.err(), Some(RNGError::EntropySourceError(error())));
        // And may be tried again.
        let mut drbg = ReseedingDRBG::<HMACDRBG_SHA512, _>::new(source, PS, policy).unwrap();
        let mut hand = by_hand::<HMACDRBG_SHA512>(PS);
        assert_eq!(request(&mut drbg, b""), generate(&mut hand, b""));
    }
}

/// Every policy, which the two checks of a source's claims do not depend on alike.
fn policies() -> [ReseedPolicy; 3] {
    [ReseedPolicy::EndOfSeedLife, every(1), ReseedPolicy::PredictionResistance]
}

#[test]
fn a_source_is_asked_only_for_what_it_claims() {
    let unsuitable = |e: Option<RNGError>| {
        matches!(e, Some(RNGError::EntropySourceError(EntropySourceError::Unsuitable(_))))
    };
    for policy in policies() {
        let source = Scripted::new();
        source.0.borrow_mut().prediction_resistant = false;
        let made = ReseedingDRBG::<CTRDRBG_AES256, _>::new(source.clone(), PS, policy);
        if policy == ReseedPolicy::PredictionResistance {
            assert!(unsuitable(made.err()));
            assert!(source.calls().is_empty());
        } else {
            request(&mut made.unwrap(), b"");
        }

        let source = Scripted::new();
        source.0.borrow_mut().full_entropy = false;
        request(
            &mut ReseedingDRBG::<CTRDRBG_AES256, _>::new(source.clone(), PS, policy).unwrap(),
            b"",
        );
        let calls = source.calls().len();
        let made = ReseedingDRBG::<CTRDRBG_AES256_NoDF, _>::new(source.clone(), PS, policy);
        assert!(unsuitable(made.err()));
        assert_eq!(source.calls().len(), calls);
    }

    // A source that stops claiming it is asked no more.
    let source = Scripted::new();
    let policy = ReseedPolicy::PredictionResistance;
    let mut drbg = ReseedingDRBG::<CTRDRBG_AES256, _>::new(source.clone(), PS, policy).unwrap();
    request(&mut drbg, b"");
    source.0.borrow_mut().prediction_resistant = false;
    assert!(unsuitable(drbg.next_int().err()));
    assert!(unsuitable(drbg.reseed_now(b"").err()));
    assert_eq!(source.calls().len(), 2);
}

/// Section 9.3.1 steps 2 and 4 come before the reseed of step 7.
#[test]
fn a_request_over_the_limits_asks_for_no_entropy() {
    fn check<D: SP800_90A_DRBG + NewUninitialized>(additional_input: &[u8]) {
        let source = Scripted::new();
        let policy = ReseedPolicy::PredictionResistance;
        let mut drbg = ReseedingDRBG::<D, _>::new(source.clone(), PS, policy).unwrap();
        let mut out = vec![0xEE; D::MAX_BYTES_PER_REQUEST as usize + 1];
        assert!(matches!(drbg.generate_out(b"", &mut out), Err(RNGError::GenericError(_))));
        assert!(out.iter().all(|b| *b == 0));
        if !additional_input.is_empty() {
            let refused = drbg.generate_out(additional_input, &mut out[..16]);
            assert!(matches!(refused, Err(RNGError::GenericError(_))));
            // Section 9.2, Reseed Process step 3, comes before its step 4.
            let refused = drbg.reseed_now(additional_input);
            assert!(matches!(refused, Err(RNGError::GenericError(_))));
        }
        assert_eq!(source.calls(), asked::<D>(0));
        // The most there may be is answered.
        out.pop();
        assert_eq!(drbg.generate_out(b"", &mut out), Ok(out.len()));
        assert_eq!(source.calls(), asked::<D>(1), "and after the reseed that was due");
        if let Some((_, rest)) = additional_input.split_first() {
            assert_eq!(drbg.reseed_now(rest), Ok(()));
            assert_eq!(drbg.generate_out(rest, &mut out), Ok(out.len()));
            assert_eq!(source.calls(), asked::<D>(3));
        }
    }
    check::<HashDRBG_SHA512>(b"");
    check::<HMACDRBG_SHA256>(b"");
    check::<CTRDRBG_AES128>(b"");
    check::<CTRDRBG_AES128_NoDF>(&[7; 33]);
    check::<CTRDRBG_AES256_NoDF>(&[7; 49]);
}

/// Only the requests answered count towards [`ReseedPolicy::EveryRequests`].
#[test]
fn a_refused_request_is_not_counted() {
    fn check<D: SP800_90A_DRBG + NewUninitialized>() {
        let source = Scripted::new();
        let mut drbg = ReseedingDRBG::<D, _>::new(source.clone(), PS, every(2)).unwrap();
        let mut too_long = vec![0; D::MAX_BYTES_PER_REQUEST as usize + 1];
        let mut refused = |drbg: &mut ReseedingDRBG<D, Scripted>| {
            let refused = drbg.generate_out(b"", &mut too_long);
            assert!(matches!(refused, Err(RNGError::GenericError(_))));
        };
        refused(&mut drbg);
        request(&mut drbg, b"");
        refused(&mut drbg);
        request(&mut drbg, b"");
        assert_eq!(source.calls(), asked::<D>(0));
        request(&mut drbg, b"");
        assert_eq!(source.calls(), asked::<D>(1));
    }
    for_every_drbg!(check);
}

#[test]
fn a_weak_source_needs_a_longer_buffer_and_nothing_else() {
    type D = HMACDRBG_SHA512;
    let source = Scripted::new();
    source.0.borrow_mut().bits_per_byte = 1;
    source.0.borrow_mut().full_entropy = false;
    let made = ReseedingDRBG::<D, _>::new(source.clone(), PS, every(1));
    let too_small = EntropySourceError::OutputBufferTooSmall(384);
    assert_eq!(made.err(), Some(RNGError::EntropySourceError(too_small)));

    let mut drbg = ReseedingDRBG::<D, _, 384>::new(source.clone(), PS, every(1)).unwrap();
    let mut hand = D::new_uninitialized();
    let first = KeyMaterial::<384>::from_bytes_as_type(&entropy(0, 384), KeyType::Seed).unwrap();
    hand.instantiate(false, first, &KeyMaterial256::new(), PS, SecurityStrength::_256bit).unwrap();
    assert_eq!(request(&mut drbg, b""), generate(&mut hand, b""));
    let then = KeyMaterial::<384>::from_bytes_as_type(&entropy(1, 256), KeyType::Seed).unwrap();
    hand.reseed(&then, b"").unwrap();
    assert_eq!(request(&mut drbg, b""), generate(&mut hand, b""));
    assert_eq!(source.calls(), [(384, 128), (384, 384), (256, 384)]);
}

#[test]
fn a_source_may_be_borrowed_and_dyn() {
    let mut owned = Scripted::new();
    let log = owned.clone();
    let source: &mut dyn EntropySource = &mut owned;
    // Both claims are passed on.
    let policy = ReseedPolicy::PredictionResistance;
    let mut drbg = ReseedingDRBG::<CTRDRBG_AES256_NoDF, _>::new(source, PS, policy).unwrap();
    let mut out = [0; 32];
    let rng: &mut dyn RNG = &mut drbg;
    assert_eq!(rng.next_bytes_out(&mut out), Ok(32));
    assert_ne!(out, [0; 32]);
    assert_eq!(log.calls(), asked::<CTRDRBG_AES256_NoDF>(1));

    log.0.borrow_mut().prediction_resistant = false;
    log.0.borrow_mut().full_entropy = false;
    fn claims(source: impl EntropySource) -> (bool, bool) {
        (source.is_prediction_resistant(), source.is_full_entropy())
    }
    assert_eq!(claims(&mut owned), (false, false));
}

/// A source claims neither property unless it says so.
#[test]
fn the_defaults_claim_nothing() {
    struct Plain;
    impl EntropySource for Plain {
        fn get_entropy_out(
            &mut self,
            _: usize,
            _: &mut [u8],
        ) -> Result<EntropySupplied, EntropySourceError> {
            Err(EntropySourceError::Unavailable)
        }
    }
    assert!(!Plain.is_prediction_resistant());
    assert!(!Plain.is_full_entropy());
}

#[test]
fn the_personalization_string_is_the_drbgs() {
    let with = |ps: &[u8]| {
        let policy = ReseedPolicy::EndOfSeedLife;
        ReseedingDRBG::<CTRDRBG_AES128_NoDF, _>::new(Scripted::new(), ps, policy)
    };
    assert_ne!(request(&mut with(b"a").unwrap(), b""), request(&mut with(b"b").unwrap(), b""));
}

/// Section 9.1, Instantiate Process step 3, comes before its step 6.
#[test]
fn a_personalization_string_over_the_limit_asks_for_no_entropy() {
    fn check<D: SP800_90A_DRBG + NewUninitialized>(limit: usize) {
        assert_eq!(D::MAX_PERSONALIZATION_STRING_LEN, limit as u64);
        let source = Scripted::new();
        let policy = ReseedPolicy::EndOfSeedLife;
        let ps = vec![7; limit + 1];
        let made = ReseedingDRBG::<D, _>::new(source.clone(), &ps, policy);
        assert!(matches!(made.err(), Some(RNGError::GenericError(_))));
        assert!(source.calls().is_empty());
        let made = ReseedingDRBG::<D, _>::new(source.clone(), &ps[1..], policy);
        assert!(made.is_ok());
        assert_eq!(source.calls(), asked::<D>(0));
    }
    check::<CTRDRBG_AES128_NoDF>(32);
    check::<CTRDRBG_AES192_NoDF>(40);
    check::<CTRDRBG_AES256_NoDF>(48);
}

/// The limits that are too long to reach in a test: 2^35 bits (Table 2), and what CTR_DRBG's
/// derivation function takes.
#[test]
fn the_length_limits_of_the_others() {
    fn limits<D: SP800_90A_DRBG>() -> (u64, u64) {
        (D::MAX_PERSONALIZATION_STRING_LEN, D::MAX_ADDITIONAL_INPUT_LEN)
    }
    for limits in [
        limits::<HashDRBG_SHA256>(),
        limits::<HashDRBG_SHA512>(),
        limits::<HMACDRBG_SHA256>(),
        limits::<HMACDRBG_SHA512>(),
    ] {
        assert_eq!(limits, (1 << 32, 1 << 32));
    }
    for limits in
        [limits::<CTRDRBG_AES128>(), limits::<CTRDRBG_AES192>(), limits::<CTRDRBG_AES256>()]
    {
        assert_eq!(limits, (u32::MAX as u64, u32::MAX as u64));
    }
}

#[cfg(feature = "std")]
mod os {
    use super::*;
    use bouncycastle_rng::OsEntropy;

    /// The lengths every `new_from_os` draws, and a reseed's.
    #[test]
    fn os_entropy_gives_the_bytes_it_is_credited_for() {
        for (bits, len) in [(192, 32), (288, 48), (384, 64), (128, 22), (256, 43)] {
            let mut out = [0u8; 80];
            let supplied = OsEntropy.get_entropy_out(bits, &mut out).unwrap();
            assert_eq!(supplied, EntropySupplied { len, entropy_bits: 6 * len });
            assert!(out[..len].chunks(11).all(|c| c.iter().any(|b| *b != 0)));
            assert!(out[len..].iter().all(|b| *b == 0));
            let too_small = Err(EntropySourceError::OutputBufferTooSmall(len));
            assert_eq!(OsEntropy.get_entropy_out(bits, &mut out[..len - 1]), too_small);
        }
        assert!(!OsEntropy.is_prediction_resistant());
        assert!(!OsEntropy.is_full_entropy());
    }

    #[test]
    fn a_drbg_over_the_operating_system() {
        let new = || ReseedingDRBG::<HashDRBG_SHA512, _>::new(OsEntropy, b"", every(1)).unwrap();
        let (mut a, mut b) = (new(), new());
        let outputs = [request(&mut a, b""), request(&mut a, b""), request(&mut b, b"")];
        assert!(outputs[0] != outputs[1] && outputs[0] != outputs[2]);

        let policy = ReseedPolicy::PredictionResistance;
        assert!(ReseedingDRBG::<HashDRBG_SHA512, _>::new(OsEntropy, b"", policy).is_err());
        assert!(ReseedingDRBG::<CTRDRBG_AES256_NoDF, _>::new(OsEntropy, b"", every(1)).is_err());
    }
}
