//! The approved continuous health tests of SP 800-90B Section 4.4, for an application that writes
//! an [`EntropySource`](crate::EntropySource) over raw noise: the Repetition Count Test
//! ([`RepetitionCountTest`]), the Adaptive Proportion Test ([`AdaptiveProportionTest`]), and both
//! with the start-up and on-demand tests of Section 4.3 ([`HealthTests`]).
//!
//! They are optional. The source's author calls them inside the source, on each sample as it is
//! digitized and before any conditioning. Nothing else in this crate runs them, or asks whether a
//! source has.
//!
//! Do not use them over:
//!
//! * an entropy source that already meets SP 800-90B, which has health tests of its own. Its
//!   author's [`EntropySource`](crate::EntropySource) passes its output on, and returns
//!   [`EntropySourceError::Failed`] when it reports that they failed;
//! * the operating system's RNG, or any other output that has been conditioned ("Health tests are
//!   applied to the outputs of a noise source before any conditioning is done", Section 4.2). It
//!   looks uniform whatever state the noise behind it is in, and would pass.
//!
//! # Usage Examples
//!
//! A noise source whose samples are bytes, assessed at 4 bits of min-entropy each:
//!
//! ```
//! use bouncycastle_core::errors::{EntropySourceError, RNGError};
//! use bouncycastle_rng::entropy_health_tests::{Alphabet, Cutoffs, HealthTests};
//! use bouncycastle_rng::{
//!     EntropySource, EntropySupplied, HashDRBG_SHA512, ReseedPolicy, ReseedingDRBG,
//! };
//!
//! # struct Device(u8);
//! # impl Device {
//! #     fn open() -> Self { Self(0) }
//! #     fn read_sample(&mut self) -> Result<u8, EntropySourceError> {
//! #         self.0 = self.0.wrapping_mul(5).wrapping_add(1);
//! #         Ok(self.0)
//! #     }
//! # }
//! const BITS_PER_SAMPLE: usize = 4;
//! // Worked out when this is compiled, as is whether the arguments can be used.
//! const CUTOFFS: Cutoffs =
//!     Cutoffs::from_min_entropy(Alphabet::NonBinary, 1000 * BITS_PER_SAMPLE as u32).unwrap();
//!
//! struct NoiseSource {
//!     device: Device,
//!     tests: HealthTests,
//! }
//!
//! impl NoiseSource {
//!     /// Runs the start-up test, whose samples are discarded.
//!     fn start(mut device: Device) -> Result<Self, EntropySourceError> {
//!         let tests = HealthTests::start_up(CUTOFFS, || Ok(device.read_sample()?.into()))?;
//!         Ok(Self { device, tests })
//!     }
//! }
//!
//! impl EntropySource for NoiseSource {
//!     fn get_entropy_out(
//!         &mut self,
//!         min_entropy_bits: usize,
//!         out: &mut [u8],
//!     ) -> Result<EntropySupplied, EntropySourceError> {
//!         let len = min_entropy_bits.div_ceil(BITS_PER_SAMPLE);
//!         let out = out.get_mut(..len).ok_or(EntropySourceError::OutputBufferTooSmall(len))?;
//!         for byte in out {
//!             *byte = self.device.read_sample()?;
//!             // A failure becomes `EntropySourceError::Failed`, now and at every later call.
//!             self.tests.do_sample((*byte).into())?;
//!         }
//!         Ok(EntropySupplied { len, entropy_bits: len * BITS_PER_SAMPLE })
//!     }
//! }
//!
//! # fn main() -> Result<(), RNGError> {
//! let source = NoiseSource::start(Device::open())?;
//! let rng = ReseedingDRBG::<HashDRBG_SHA512, _>::new(source, b"", ReseedPolicy::EndOfSeedLife)?;
//! # Ok(())
//! # }
//! ```
//!
//! A source that conditions its samples tests each raw one first, and then conditions them.
//!
//! Each noise source has a [`HealthTests`] of its own, with the cutoffs of its own assessment. Over
//! the samples of two sources in turn, one that is stuck never repeats a sample twice running.
//!
//! # When a test fails
//!
//! The failure stays: every later sample is refused with the same [`HealthTestFailure`]. It
//! converts to [`EntropySourceError::Failed`], which ends a
//! [`ReseedingDRBG`](crate::ReseedingDRBG) for good. To go on, the author makes the tests anew with
//! [`HealthTests::start_up`], which runs the start-up test again, and the application a new DRBG.
//!
//! In the terms of Section 4.3, requirement 2, that is a persistent failure, after which "the
//! entropy source shall not produce any outputs" until it is reset. An author who wants to treat
//! some failures as intermittent, and restart without reporting `Failed`, decides so in the source,
//! and owes the evidence the requirement asks for: that such failures are "extremely likely to be
//! intermittent", and that a permanent one is still detected and signalled.
//!
//! # Memory Usage
//!
//! The tests hold no samples but the last one and the first of the current window: a
//! [`HealthTests`] is at most 72 bytes. They allocate nothing and need no feature.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * These tests do not assess entropy. The min-entropy per sample is an input, and comes from the
//!   offline assessment of Sections 3, 5 and 6; overstated, it gives cutoffs that let a weak source
//!   pass. They detect gross failures only, and say nothing of noise that is predictable but varied:
//!   a counter passes.
//! * Using them does not make a source compliant with SP 800-90B, which also asks for that
//!   assessment, for tests of the source's own known failure modes (Section 4.3, requirement 8)
//!   and for documentation.
//! * Output drawn just before a failure was signalled may already have been poor (Section 4.2).
//! * Samples are secret. The tests wipe the two they hold when they are done with them, show none
//!   in `Debug` or in an error, and take the same time whether or not a sample equals another. That
//!   a test failed is not secret.

use bouncycastle_core::errors::EntropySourceError;
use bouncycastle_utils::ct::Condition;
use bouncycastle_utils::secret::Secret;
use core::fmt;

/// Whether a noise source "produces only two distinct values" or more (SP 800-90B Section 4.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alphabet {
    /// Two distinct values, whichever they are.
    Binary,
    /// More than two.
    NonBinary,
}

impl Alphabet {
    /// The window size W of the Adaptive Proportion Test, in samples: 1024 for binary noise and 512
    /// for non-binary.
    pub const fn window(self) -> u32 {
        match self {
            Self::Binary => 1024,
            Self::NonBinary => 512,
        }
    }

    /// The most min-entropy per sample [`Cutoffs::from_min_entropy`] takes, in thousandths of a bit.
    const fn max_millibits(self) -> u32 {
        match self {
            Self::Binary => 1000,
            Self::NonBinary => 8000,
        }
    }
}

/// The cutoff values C of the two tests, for one noise source.
///
/// Every function that makes one is `const`. In a `const`, as in the
/// [module's example](self#usage-examples), arguments that cannot be used are an error when the
/// program is compiled, and the arithmetic is not part of the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cutoffs {
    alphabet: Alphabet,
    repetition_count: u32,
    adaptive_proportion: u32,
}

impl Cutoffs {
    /// The cutoffs for a source assessed at `min_entropy_millibits` thousandths of a bit of
    /// min-entropy per sample (H of SP 800-90B Section 4.4; 500 is half a bit), at a false positive
    /// probability of 2^-40. Round an assessment down.
    ///
    /// `None` is as for [`Self::from_min_entropy_and_alpha`].
    pub const fn from_min_entropy(alphabet: Alphabet, min_entropy_millibits: u32) -> Option<Self> {
        Self::from_min_entropy_and_alpha(alphabet, min_entropy_millibits, 40)
    }

    /// As [`Self::from_min_entropy`], at a false positive probability α of 2^-`alpha_exponent`, from
    /// 20 to 60. Section 4.3, requirement 3, recommends 2^-20 to 2^-40 and accepts lower.
    ///
    /// At 4 bits a sample, a healthy source assessed exactly fails about once in a million samples at
    /// 2^-20, which is one start-up test in a thousand, and about once in 10^12 at 2^-40, one start-up
    /// test in 10^9. A failure ends the [`ReseedingDRBG`](crate::ReseedingDRBG) over the source for
    /// good: a 256-bit one with
    /// [`PredictionResistance`](crate::ReseedPolicy::PredictionResistance), after some 17,000 requests
    /// on average at 2^-20.
    ///
    /// `None` if `alpha_exponent` is out of its range; if the entropy is 0, or more than 1000 for a
    /// binary source or 8000 for another; or if it is under `alpha_exponent` / W bits, when not even
    /// a window of one value is improbable enough ([`RepetitionCountTest::cutoff`] takes less).
    ///
    /// Samples of more than 8 bits are reduced first, as their assessment needs in any case: an
    /// alphabet of over 256 "shall be reduced to at most 256 symbols" (Section 3.1.3, by the method of
    /// Section 6.4). The reduced sample is then what is assessed, what is tested, and what the source
    /// counts in [`EntropySupplied::entropy_bits`](crate::EntropySupplied::entropy_bits), even where it
    /// gives out the whole one: "the maximum amount of entropy possible per n-bit sample is m bits".
    pub const fn from_min_entropy_and_alpha(
        alphabet: Alphabet,
        min_entropy_millibits: u32,
        alpha_exponent: u32,
    ) -> Option<Self> {
        // Checks the other arguments' ranges.
        let Some(repetition_count) =
            RepetitionCountTest::cutoff(min_entropy_millibits, alpha_exponent)
        else {
            return None;
        };
        if min_entropy_millibits > alphabet.max_millibits() {
            return None;
        }
        // The cutoff is for a value fixed beforehand in W samples (Table 2 and footnote 10), where
        // the test counts the window's first sample in the W - 1 after it, and for binary noise the
        // other value too. So a healthy window fails more often than α: about 9 times at 2^-40 near
        // 8 bits, and past 8 bits far more, which is why no more is taken.
        match binomial_cutoff(alphabet.window(), min_entropy_millibits, alpha_exponent) {
            Some(adaptive_proportion) => Self::new(alphabet, repetition_count, adaptive_proportion),
            None => None,
        }
    }

    /// Cutoffs the author has chosen.
    ///
    /// `None` if either is one its own test refuses ([`RepetitionCountTest::new`],
    /// [`AdaptiveProportionTest::new`]), or if `repetition_count` is the window and
    /// `adaptive_proportion` together or more, a run that the other test always stops first.
    pub const fn new(
        alphabet: Alphabet,
        repetition_count: u32,
        adaptive_proportion: u32,
    ) -> Option<Self> {
        if !RepetitionCountTest::takes(repetition_count)
            || !AdaptiveProportionTest::takes(alphabet, adaptive_proportion)
            // At worst a run begins with the second sample of a window, whose other W - 1 are then
            // not counted, and the next window fails at its C-th.
            || repetition_count >= alphabet.window() + adaptive_proportion
        {
            return None;
        }
        Some(Self { alphabet, repetition_count, adaptive_proportion })
    }

    /// The alphabet the cutoffs are for.
    pub const fn alphabet(&self) -> Alphabet {
        self.alphabet
    }

    /// The cutoff of the Repetition Count Test.
    pub const fn repetition_count(&self) -> u32 {
        self.repetition_count
    }

    /// The cutoff of the Adaptive Proportion Test.
    pub const fn adaptive_proportion(&self) -> u32 {
        self.adaptive_proportion
    }
}

/// The smallest C with Pr(X >= C) <= 2^-`alpha_exponent`, for X the number of successes in `window`
/// trials of probability p = 2^-(`millibits` / 1000): `1+CRITBINOM(W, power(2,-H), 1-α)` of SP
/// 800-90B footnote 10. `None` if that is more than `window`, which is a power of two.
///
/// Pr(X >= C) is summed from C = W down, over the terms t(j) = binom(W, j) p^j q^(W-j), where
/// t(W) = p^W and t(j-1) = t(j) * (q/p) * j / (W-j+1). In integers, as `core` has no `exp2`, and so
/// that the result is the same on every target. Rounding moves a sum by less than 1 part in 2^40,
/// and over every argument `Cutoffs` passes none comes within 1 part in 2^21 of 2^-`alpha_exponent`:
/// the result is exact. The crate's tests hold it to an independent calculation.
const fn binomial_cutoff(window: u32, millibits: u32, alpha_exponent: u32) -> Option<u32> {
    /// 1 in 64-bit fixed point.
    const ONE: u128 = 1 << 64;
    /// ln 2 in 64-bit fixed point, rounded down.
    const LN_2: u128 = 0xB172_17F7_D1CF_79AB;

    // 2^-f for the fraction f of H, as e^(-f ln 2) = 1 - y + y^2/2! - ..., with y < 0.7.
    let y = (millibits % 1000) as u128 * LN_2 / 1000;
    let mut power = ONE;
    let mut term = ONE;
    let mut n = 1;
    while term != 0 {
        term = term * y / (n * ONE);
        power = if n % 2 == 1 { power - term } else { power + term };
        n += 1;
    }
    let p = power >> (millibits / 1000);
    let q = ONE - p;

    // A term and the sum share one exponent: their values are `term` and `sum` times
    // 2^-`exponent`, with `sum` at most 2^63. First p^W, by squaring.
    let mut term = power >> 1;
    let mut exponent = 63 + millibits / 1000;
    let mut squarings = window.ilog2();
    while squarings > 0 {
        term = (term * term) >> 63;
        exponent = 2 * exponent - 63;
        if term < 1 << 62 {
            term <<= 1;
            exponent += 1;
        }
        squarings -= 1;
    }

    let mut sum = term;
    let mut j = window;
    loop {
        // Here `sum` is Pr(X >= j). That is 1 at j = 0, if not before, so the loop ends.
        let exceeds_alpha = exponent <= alpha_exponent
            || (exponent - alpha_exponent < 64 && sum > 1 << (exponent - alpha_exponent));
        if exceeds_alpha {
            return if j == window { None } else { Some(j + 1) };
        }
        term = term * q / p * j as u128 / (window - j + 1) as u128;
        sum += term;
        while sum > 1 << 63 {
            term >>= 1;
            sum >>= 1;
            exponent -= 1;
        }
        j -= 1;
    }
}

/// Which test a noise source failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthTestFailure {
    /// The Repetition Count Test: a value came too many times in a row.
    RepetitionCount,
    /// The Adaptive Proportion Test: a value came too often in a window.
    AdaptiveProportion,
}

impl HealthTestFailure {
    const fn message(self) -> &'static str {
        match self {
            Self::RepetitionCount => "the noise source failed the Repetition Count Test",
            Self::AdaptiveProportion => "the noise source failed the Adaptive Proportion Test",
        }
    }
}

impl fmt::Display for HealthTestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for HealthTestFailure {}

impl From<HealthTestFailure> for EntropySourceError {
    /// [`EntropySourceError::Failed`], with the name of the test.
    fn from(failure: HealthTestFailure) -> Self {
        Self::Failed(failure.message())
    }
}

/// The Repetition Count Test (SP 800-90B Section 4.4.1): fails when a value comes as many times
/// in a row as its cutoff, as from a source that is stuck.
///
/// [`HealthTests`] runs it with the other tests; alone, it is for a source that puts a test of its
/// own in the other's place (Section 4.5). It starts anew only by making another.
#[derive(Debug)]
pub struct RepetitionCountTest {
    cutoff: u32,
    /// A, the last sample.
    last: Secret<u64>,
    /// B, how many times in a row it has come; 0 before the first sample. At the cutoff the test
    /// has failed.
    repetitions: Secret<u64>,
}

impl RepetitionCountTest {
    /// Before its first sample. `None` if `cutoff` is under 2, which fails every sample.
    pub const fn new(cutoff: u32) -> Option<Self> {
        if Self::takes(cutoff) { Some(Self::untested(cutoff)) } else { None }
    }

    /// The cutoff for `min_entropy_millibits` thousandths of a bit of min-entropy per sample, however
    /// many, at a false positive probability of 2^-`alpha_exponent`. `None` if the entropy is 0, or
    /// the exponent not from 20 to 60.
    ///
    /// 4 bits is 4000: 4 is taken too, as four thousandths of a bit, and at 2^-40 its cutoff is 10,001
    /// where that of 4 bits is 11.
    pub const fn cutoff(min_entropy_millibits: u32, alpha_exponent: u32) -> Option<u32> {
        if min_entropy_millibits == 0 || alpha_exponent < 20 || alpha_exponent > 60 {
            return None;
        }
        // C = 1 + ceil(-log2(α) / H).
        Some(1 + (1000 * alpha_exponent).div_ceil(min_entropy_millibits))
    }

    const fn takes(cutoff: u32) -> bool {
        cutoff >= 2
    }

    const fn untested(cutoff: u32) -> Self {
        Self { cutoff, last: Secret::new(), repetitions: Secret::new() }
    }

    /// Tests the next sample; see [`HealthTests::do_sample`].
    pub fn do_sample(&mut self, sample: u64) -> Result<(), HealthTestFailure> {
        self.outcome()?;
        // Steps 3 and 4, X = next(): "If (X = A), B=B+1", and "else: A=X, B=1". The first sample
        // does steps 1 and 2 (A = next(), B = 1) by the same assignments, B being 0 before it.
        let repeated = Condition::<u64>::is_equal(sample, *self.last);
        *self.repetitions = repeated.select(*self.repetitions + 1, 1);
        *self.last = sample;
        // Step 4: "If (B ≥ C), signal a failure."
        let outcome = self.outcome();
        if outcome.is_err() {
            self.last.zeroize();
        }
        outcome
    }

    fn outcome(&self) -> Result<(), HealthTestFailure> {
        if *self.repetitions >= self.cutoff as u64 {
            return Err(HealthTestFailure::RepetitionCount);
        }
        Ok(())
    }
}

/// The Adaptive Proportion Test (SP 800-90B Section 4.4.2): fails when the first sample of a
/// window comes as many times in it as the cutoff, as from a source that has become biased.
///
/// For a binary source the other value is counted as well, by the extension the section allows
/// ("also checking that W-B ≥ C"), so that the window fails whichever of the two is too frequent.
///
/// [`HealthTests`] runs it with the other tests; alone, it is for a source that puts a test of its
/// own in the other's place (Section 4.5). It starts anew only by making another.
#[derive(Debug)]
pub struct AdaptiveProportionTest {
    alphabet: Alphabet,
    cutoff: u32,
    /// The samples of the current window so far.
    seen: u32,
    /// A, the window's first sample.
    first: Secret<u64>,
    /// B, how many of them are equal to it, itself included. At the cutoff the test has failed.
    matches: Secret<u64>,
}

impl AdaptiveProportionTest {
    /// Before the first sample of its first window. [`Cutoffs::from_min_entropy`] works out a cutoff.
    ///
    /// `None` if `cutoff` is over the window, which fails none; or is under 2, or for a binary source
    /// not over half of the window, which fails every window.
    pub const fn new(alphabet: Alphabet, cutoff: u32) -> Option<Self> {
        if Self::takes(alphabet, cutoff) { Some(Self::untested(alphabet, cutoff)) } else { None }
    }

    const fn takes(alphabet: Alphabet, cutoff: u32) -> bool {
        let least = match alphabet {
            // Both values are counted, and one of them comes at least W/2 times in any window.
            Alphabet::Binary => alphabet.window() / 2 + 1,
            Alphabet::NonBinary => 2,
        };
        least <= cutoff && cutoff <= alphabet.window()
    }

    const fn untested(alphabet: Alphabet, cutoff: u32) -> Self {
        Self { alphabet, cutoff, seen: 0, first: Secret::new(), matches: Secret::new() }
    }

    /// Tests the next sample; see [`HealthTests::do_sample`].
    pub fn do_sample(&mut self, sample: u64) -> Result<(), HealthTestFailure> {
        self.outcome()?;
        // Step 1, A = next(). The count then makes B 1, which is step 2.
        if self.seen == 0 {
            *self.first = sample;
        }
        // Step 3: "If (A = next()) B=B+1".
        self.seen += 1;
        // Counted without a branch on whether they are equal, as is the repetition count: that says
        // something of a secret sample.
        *self.matches += Condition::<u64>::is_equal(sample, *self.first).select(1, 0);
        // Step 3: "If (B ≥ C) signal a failure".
        let outcome = self.outcome();
        // Step 4, "Go to Step 1", after W samples.
        let window_is_over = self.seen == self.alphabet.window();
        if outcome.is_err() || window_is_over {
            self.first.zeroize();
        }
        if outcome.is_ok() && window_is_over {
            self.seen = 0;
            self.matches.zeroize();
        }
        outcome
    }

    fn outcome(&self) -> Result<(), HealthTestFailure> {
        // The extension's W - B >= C, signalled at the sample that settles it and not at the end
        // of the window. The cutoff is right for this count too: the other value's probability is
        // also at most 2^-H.
        let others = match self.alphabet {
            Alphabet::Binary => self.seen as u64 - *self.matches,
            Alphabet::NonBinary => 0,
        };
        let cutoff = self.cutoff as u64;
        if *self.matches >= cutoff || others >= cutoff {
            return Err(HealthTestFailure::AdaptiveProportion);
        }
        Ok(())
    }
}

/// The two continuous health tests over one noise source, past their start-up test. The
/// [module docs](self) have an example, and when not to use this.
///
/// A sample is a `u64`: a bit as 0 or 1, and a byte or a wider sample by `into()`. Only whether two
/// are equal matters. It is tested as it was assessed: where the assessment was of samples reduced
/// to fewer bits (Section 6.4), the tests are given the reduced samples.
#[derive(Debug)]
pub struct HealthTests {
    cutoffs: Cutoffs,
    repetition_count: RepetitionCountTest,
    adaptive_proportion: AdaptiveProportionTest,
}

impl HealthTests {
    /// The samples the start-up and on-demand tests read: "at least 1024 consecutive samples" (SP
    /// 800-90B Section 4.3, requirement 4).
    pub const START_UP_SAMPLES: u32 = 1024;

    /// Runs the start-up test: the continuous tests over [`Self::START_UP_SAMPLES`] consecutive
    /// samples, which `next` reads from the noise source. They "shall not be available for normal
    /// operations until the tests are completed" (Section 4.2): discard them, or keep them until
    /// this has returned `Ok`. A source that has a warm-up phase ends it first.
    ///
    /// # Errors
    /// [`EntropySourceError::Failed`] if a test fails, and any error `next` returns; either ends the
    /// test at that sample.
    pub fn start_up(
        cutoffs: Cutoffs,
        mut next: impl FnMut() -> Result<u64, EntropySourceError>,
    ) -> Result<Self, EntropySourceError> {
        let mut tests = Self::untested(cutoffs);
        for _ in 0..Self::START_UP_SAMPLES {
            tests.do_sample(next()?)?;
        }
        // Swapped out and not moved: a move would leave the last sample in this frame, with no drop
        // to zeroize it.
        Ok(core::mem::replace(&mut tests, Self::untested(cutoffs)))
    }

    /// Runs the start-up test on demand (Section 4.3, requirement 5), with its errors and the same
    /// care for the samples `next` reads. The continuous tests go on through those samples too, so
    /// that none goes untested, whether or not the on-demand test is completed.
    ///
    /// A failure is this `HealthTests`' failure. Tests that have failed already stay failed, and
    /// `next` is not called.
    pub fn test_on_demand(
        &mut self,
        mut next: impl FnMut() -> Result<u64, EntropySourceError>,
    ) -> Result<(), EntropySourceError> {
        self.outcome()?;
        // "The on-demand tests shall include at least the same testing done by the start-up tests":
        // tests that begin with the first of these samples, as at start-up, beside the continuous
        // ones, which are at some point of a run and a window.
        let mut start_up = Self::untested(self.cutoffs);
        for _ in 0..Self::START_UP_SAMPLES {
            let sample = next()?;
            self.do_sample(sample)?;
            if let Err(failure) = start_up.do_sample(sample) {
                core::mem::swap(self, &mut start_up);
                return Err(failure.into());
            }
        }
        Ok(())
    }

    /// Runs both continuous tests on the next sample from the noise source. Every sample is tested,
    /// once and in order, whether or not it is used.
    ///
    /// # Errors
    /// The failure, if this sample makes a test fail or an earlier one did.
    pub fn do_sample(&mut self, sample: u64) -> Result<(), HealthTestFailure> {
        self.outcome()?;
        self.repetition_count.do_sample(sample)?;
        self.adaptive_proportion.do_sample(sample)
    }

    const fn untested(cutoffs: Cutoffs) -> Self {
        Self {
            cutoffs,
            repetition_count: RepetitionCountTest::untested(cutoffs.repetition_count),
            adaptive_proportion: AdaptiveProportionTest::untested(
                cutoffs.alphabet,
                cutoffs.adaptive_proportion,
            ),
        }
    }

    fn outcome(&self) -> Result<(), HealthTestFailure> {
        self.repetition_count.outcome()?;
        self.adaptive_proportion.outcome()
    }
}
