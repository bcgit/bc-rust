//! The health tests of SP 800-90B Section 4.4: the cutoffs against the specification's own figures
//! and a calculation made outside the crate; each test at its boundaries and against the section's
//! pseudocode; the start-up and on-demand tests; and a source that runs them under a
//! `ReseedingDRBG`.

use bouncycastle_core::errors::{EntropySourceError, RNGError};
use bouncycastle_core::key_material::{KeyMaterial0, KeyMaterial256, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{HashOneShot, RNG};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_rng::entropy_health_tests::Alphabet::{Binary, NonBinary};
use bouncycastle_rng::entropy_health_tests::{
    AdaptiveProportionTest, Alphabet, Cutoffs, HealthTestFailure, HealthTests, RepetitionCountTest,
};
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{
    EntropySource, EntropySupplied, HashDRBG_SHA256, ReseedPolicy, ReseedingDRBG, SP800_90A_DRBG,
};
use std::cell::Cell;
use std::fmt::Write;

const RCT_FAILED: EntropySourceError =
    EntropySourceError::Failed("the noise source failed the Repetition Count Test");
const APT_FAILED: EntropySourceError =
    EntropySourceError::Failed("the noise source failed the Adaptive Proportion Test");

fn cutoffs(alphabet: Alphabet, repetition_count: u32, adaptive_proportion: u32) -> Cutoffs {
    Cutoffs::new(alphabet, repetition_count, adaptive_proportion).unwrap()
}

/// A healthy start-up's samples: no value twice in a row, and each four times in a window of 512.
fn ramp() -> impl FnMut() -> Result<u64, EntropySourceError> {
    let mut i = 0;
    move || {
        i += 1;
        Ok(i % 128)
    }
}

/// Bytes that look uniform, the same at every run.
fn fixed_random_bytes(len: usize) -> Vec<u8> {
    let seed = KeyMaterial256::from_bytes_as_type(&[0x5a; 32], KeyType::Seed).unwrap();
    let mut drbg = HashDRBG_SHA256::new_uninitialized();
    let strength = SecurityStrength::_128bit;
    drbg.instantiate(false, seed, &KeyMaterial0::new(), b"noise", strength).unwrap();
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(1 << 16) {
        drbg.next_bytes_out(chunk).unwrap();
    }
    out
}

/*** Cutoffs ***/

#[test]
fn cutoffs_are_the_specifications() {
    // Section 4.4.1: 2.0 bits at 2^-20, and eight bits at about 1 in 10^12.
    assert_eq!(RepetitionCountTest::cutoff(2000, 20), Some(11));
    assert_eq!(RepetitionCountTest::cutoff(8000, 40), Some(6));

    // Table 2, every row.
    let table_2 = [
        (Binary, [(200, 941), (400, 840), (600, 748), (800, 664), (1000, 589)]),
        (NonBinary, [(500, 410), (1000, 311), (2000, 177), (4000, 62), (8000, 13)]),
    ];
    for (alphabet, rows) in table_2 {
        for (entropy, cutoff) in rows {
            let c = Cutoffs::from_min_entropy_and_alpha(alphabet, entropy, 20).unwrap();
            assert_eq!(c.adaptive_proportion(), cutoff, "{alphabet:?} {entropy}");
            assert_eq!(c.alphabet(), alphabet);
        }
    }
}

/// The default is the lower end of the range Section 4.3, requirement 3, recommends.
#[test]
fn the_default_alpha_is_2_to_the_minus_40() {
    for (alphabet, entropy) in [(Binary, 500), (NonBinary, 500), (NonBinary, 8000)] {
        let c = Cutoffs::from_min_entropy(alphabet, entropy);
        assert!(c.is_some());
        assert_eq!(c, Cutoffs::from_min_entropy_and_alpha(alphabet, entropy, 40));
    }
}

/// Adaptive proportion cutoffs at 2^-20, 2^-30, 2^-40 and 2^-60, and 0 for none, from a Python
/// script that sums the definition, Pr(X >= C) for X binomial, in 200-bit arithmetic (mpmath).
const APT_CUTOFFS: [(Alphabet, u32, [u32; 4]); 23] = [
    (Binary, 19, [0, 0, 0, 0]),
    (Binary, 20, [1024, 0, 0, 0]),
    (Binary, 21, [1024, 0, 0, 0]),
    (Binary, 100, [991, 999, 1005, 1014]),
    (Binary, 333, [873, 888, 900, 919]),
    (Binary, 500, [793, 810, 824, 847]),
    (Binary, 750, [684, 703, 719, 744]),
    (Binary, 999, [589, 609, 626, 653]),
    (Binary, 1000, [589, 609, 625, 652]),
    (NonBinary, 39, [0, 0, 0, 0]),
    (NonBinary, 40, [512, 0, 0, 0]),
    (NonBinary, 41, [512, 0, 0, 0]),
    (NonBinary, 125, [497, 502, 506, 512]),
    (NonBinary, 333, [449, 459, 466, 479]),
    (NonBinary, 1500, [234, 248, 260, 279]),
    (NonBinary, 2500, [135, 147, 157, 174]),
    // The argument whose tail comes nearest to α.
    (NonBinary, 2309, [150, 162, 173, 190]),
    (NonBinary, 3000, [103, 114, 123, 139]),
    (NonBinary, 5000, [39, 46, 51, 62]),
    (NonBinary, 6000, [25, 31, 35, 44]),
    (NonBinary, 7000, [18, 22, 26, 32]),
    (NonBinary, 7999, [13, 16, 19, 25]),
    (NonBinary, 8000, [13, 16, 19, 25]),
];

const ALPHA_EXPONENTS: [u32; 4] = [20, 30, 40, 60];

fn adaptive_proportion_cutoffs(alphabet: Alphabet, entropy: u32) -> [u32; 4] {
    ALPHA_EXPONENTS.map(|k| {
        Cutoffs::from_min_entropy_and_alpha(alphabet, entropy, k)
            .map_or(0, |c| c.adaptive_proportion())
    })
}

#[test]
fn adaptive_proportion_cutoffs_match_an_independent_calculation() {
    for (alphabet, entropy, expected) in APT_CUTOFFS {
        assert_eq!(adaptive_proportion_cutoffs(alphabet, entropy), expected, "{entropy}");
    }
}

/// Every entropy there is, by the digest of the lines `W H C20 C30 C40 C60` that the same script
/// wrote.
#[test]
fn every_adaptive_proportion_cutoff_matches_an_independent_calculation() {
    let mut lines = String::new();
    for (alphabet, max) in [(Binary, 1000), (NonBinary, 8000)] {
        for entropy in 1..=max {
            let [a, b, c, d] = adaptive_proportion_cutoffs(alphabet, entropy);
            writeln!(lines, "{} {entropy} {a} {b} {c} {d}", alphabet.window()).unwrap();
        }
    }
    let expected = "5e2839cc7f602db7dbea4aa31cac685adb5a2711f4505ba2e37f42ce7066cbf4";
    let digest = SHA256::hash(lines.as_bytes());
    let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, expected);
}

/// "C is the smallest integer satisfying the inequality α ≥ 2^(−H(C−1))".
#[test]
fn every_repetition_count_cutoff_is_the_smallest_there_is() {
    for entropy in (1..=8000).chain([8001, 20_000, 64_000, u32::MAX]) {
        for k in 20..=60 {
            let c = RepetitionCountTest::cutoff(entropy, k).unwrap();
            assert!(entropy as u64 * (c as u64 - 1) >= 1000 * k as u64, "{entropy} {k}");
            assert!(entropy as u64 * (c as u64 - 2) < 1000 * k as u64, "{entropy} {k}");
            if let Some(both) = Cutoffs::from_min_entropy_and_alpha(NonBinary, entropy, k) {
                assert_eq!(both.repetition_count(), c);
            }
        }
    }
    assert_eq!(RepetitionCountTest::cutoff(0, 20), None);
    for (k, taken) in [(0, false), (19, false), (20, true), (60, true), (61, false)] {
        assert_eq!(RepetitionCountTest::cutoff(1000, k).is_some(), taken, "{k}");
    }
    assert_eq!(RepetitionCountTest::cutoff(1000, u32::MAX), None);
}

#[test]
fn arguments_out_of_range_give_no_cutoffs() {
    for (alphabet, most) in [(Binary, 1000), (NonBinary, 8000)] {
        assert!(Cutoffs::from_min_entropy(alphabet, 0).is_none());
        assert!(Cutoffs::from_min_entropy(alphabet, most).is_some());
        assert!(Cutoffs::from_min_entropy(alphabet, most + 1).is_none());
        assert!(Cutoffs::from_min_entropy(alphabet, u32::MAX).is_none());
        for (k, taken) in [(0, false), (19, false), (20, true), (60, true), (61, false)] {
            let c = Cutoffs::from_min_entropy_and_alpha(alphabet, most, k);
            assert_eq!(c.is_some(), taken, "{k}");
        }
        assert!(Cutoffs::from_min_entropy_and_alpha(alphabet, most, u32::MAX).is_none());
    }
}

#[test]
fn cutoffs_that_make_a_test_meaningless_are_refused() {
    // (alphabet, repetition count, adaptive proportion, taken)
    let cases = [
        (NonBinary, 1, 100, false),
        (NonBinary, 2, 100, true),
        (NonBinary, 10, 1, false),
        (NonBinary, 10, 2, true),
        (NonBinary, 10, 512, true),
        (NonBinary, 10, 513, false),
        (NonBinary, 611, 100, true),
        (NonBinary, 612, 100, false),
        (NonBinary, u32::MAX, 100, false),
        (Binary, 0, 600, false),
        (Binary, 10, 512, false),
        (Binary, 10, 513, true),
        (Binary, 10, 1024, true),
        (Binary, 10, 1025, false),
        (Binary, 1623, 600, true),
        (Binary, 1624, 600, false),
    ];
    for (alphabet, repetition, proportion, taken) in cases {
        let c = Cutoffs::new(alphabet, repetition, proportion);
        assert_eq!(c.is_some(), taken, "{alphabet:?} {repetition} {proportion}");
        // Each test alone refuses the cutoff for the same reason, but for the one about both.
        let alone = RepetitionCountTest::new(repetition).is_some()
            && AdaptiveProportionTest::new(alphabet, proportion).is_some();
        assert_eq!(alone, taken || repetition >= alphabet.window() + proportion);
        if let Some(c) = c {
            assert_eq!(c.alphabet(), alphabet);
            assert_eq!(c.repetition_count(), repetition);
            assert_eq!(c.adaptive_proportion(), proportion);
        }
    }
    // Why the least for a binary source is 513: this window has 512 of each value.
    let mut apt = AdaptiveProportionTest::new(Binary, 513).unwrap();
    for i in 0..1024 {
        apt.do_sample(i % 2).unwrap();
    }
}

/// The longest run the Adaptive Proportion Test lets by, which is why a repetition cutoff of the
/// window and its own cutoff together is refused.
#[test]
fn the_adaptive_proportion_test_ends_a_run_within_a_window_and_its_cutoff() {
    let mut rct = RepetitionCountTest::new(611).unwrap();
    let mut apt = AdaptiveProportionTest::new(NonBinary, 100).unwrap();
    rct.do_sample(1).unwrap();
    apt.do_sample(1).unwrap();
    for _ in 0..610 {
        rct.do_sample(2).unwrap();
        apt.do_sample(2).unwrap();
    }
    assert_eq!(rct.do_sample(2), Err(HealthTestFailure::RepetitionCount));
    assert_eq!(apt.do_sample(2), Err(HealthTestFailure::AdaptiveProportion));
}

/*** The Repetition Count Test ***/

#[test]
fn repetition_count_fails_at_its_cutoff() {
    // 0, the last sample as it is before there is one, counts once like any other.
    for value in [0, 1, u64::MAX] {
        for cutoff in [2, 3, 11, 1025, 70_000] {
            let mut rct = RepetitionCountTest::new(cutoff).unwrap();
            // One short of the cutoff, as often as it comes.
            for _ in 0..3 {
                for _ in 1..cutoff {
                    rct.do_sample(value).unwrap();
                }
                rct.do_sample(value ^ 1).unwrap();
            }
            for _ in 1..cutoff {
                rct.do_sample(value).unwrap();
            }
            assert_eq!(rct.do_sample(value), Err(HealthTestFailure::RepetitionCount));
            // And so it stays.
            for other in 0..1000 {
                assert_eq!(rct.do_sample(other), Err(HealthTestFailure::RepetitionCount));
            }
        }
    }
}

#[test]
fn samples_are_compared_in_all_their_bits() {
    for bit in 0..64 {
        let mut rct = RepetitionCountTest::new(2).unwrap();
        let mut apt = AdaptiveProportionTest::new(NonBinary, 2).unwrap();
        for sample in [5, 5 ^ (1 << bit)] {
            rct.do_sample(sample).unwrap();
            apt.do_sample(sample).unwrap();
        }
    }
}

/*** The Adaptive Proportion Test ***/

/// The index of the first sample that fails, if one does.
fn first_failure(
    (alphabet, cutoff): (Alphabet, u32),
    samples: impl IntoIterator<Item = u64>,
) -> Option<usize> {
    let mut apt = AdaptiveProportionTest::new(alphabet, cutoff).unwrap();
    samples.into_iter().position(|s| apt.do_sample(s).is_err())
}

/// A window of 512: its first sample, `matches` in all, the last at `last`, among others that
/// do not repeat.
fn window(first: u64, matches: usize, last: usize) -> Vec<u64> {
    let mut w: Vec<u64> = (1000..1512).collect();
    w[..matches - 1].fill(first);
    w[last] = first;
    w
}

#[test]
fn adaptive_proportion_fails_at_its_cutoff_and_not_past_its_window() {
    let c = (NonBinary, 13);
    for first in [0, 7] {
        // At the cutoff, at the window's last sample and before.
        assert_eq!(first_failure(c, window(first, 13, 511)), Some(511));
        assert_eq!(first_failure(c, window(first, 13, 300)), Some(300));
        // One short, and the sample after the window is the first of the next: the count begins
        // again with it.
        let short = window(first, 12, 511);
        let next = window(first, 12, 400);
        assert_eq!(first_failure(c, short.iter().chain(&next).copied()), None);
        let over = window(first, 13, 511);
        assert_eq!(first_failure(c, short.iter().chain(&over).copied()), Some(1023));
    }
    // Only the first sample is counted.
    let mut w = window(7, 1, 0);
    w[1..].fill(8);
    assert_eq!(first_failure(c, w.iter().copied()), None);
    // In the next window that value is the first.
    assert_eq!(first_failure(c, w.iter().copied().chain([8; 13])), Some(512 + 12));
}

#[test]
fn adaptive_proportion_cutoff_of_the_whole_window() {
    let c = (NonBinary, 512);
    assert_eq!(first_failure(c, [3; 600]), Some(511));
    let c = (Binary, 1024);
    assert_eq!(first_failure(c, [1; 1100]), Some(1023));
    assert_eq!(first_failure(c, [0].into_iter().chain([1; 1023])), None);
}

#[test]
fn a_binary_window_counts_both_values() {
    let c = (Binary, 589);
    // The first sample is the rare one: W - B reaches the cutoff at the 589th of the others.
    let rare_first = |others: usize| {
        let mut w = [0u64; 1024];
        w[1024 - others..].fill(1);
        w
    };
    assert_eq!(first_failure(c, rare_first(588)), None);
    assert_eq!(first_failure(c, rare_first(589)), Some(1023));
    // The first sample is the frequent one.
    let frequent_first = |matches: usize| {
        let mut w = [1u64; 1024];
        w[matches..].fill(0);
        w
    };
    assert_eq!(first_failure(c, frequent_first(588)), None);
    assert_eq!(first_failure(c, frequent_first(589)), Some(588));
}

#[test]
fn an_adaptive_proportion_failure_stays() {
    for (alphabet, cutoff, rare) in [(NonBinary, 13, 0), (Binary, 589, 0), (Binary, 589, 1)] {
        let mut apt = AdaptiveProportionTest::new(alphabet, cutoff).unwrap();
        for _ in 0..rare {
            apt.do_sample(1).unwrap();
        }
        assert!((0..cutoff).any(|_| apt.do_sample(0).is_err()));
        for sample in 0..3000 {
            assert_eq!(apt.do_sample(sample % 2), Err(HealthTestFailure::AdaptiveProportion));
        }
    }
    // A failure at a window's last sample is not lost with the window.
    for (alphabet, first) in [(NonBinary, 3), (Binary, 3), (Binary, 4)] {
        let window = alphabet.window();
        let cutoff = if first == 3 { window } else { window - 1 };
        let mut apt = AdaptiveProportionTest::new(alphabet, cutoff).unwrap();
        apt.do_sample(first).unwrap();
        for _ in 2..window {
            apt.do_sample(3).unwrap();
        }
        for _ in 0..3000 {
            assert_eq!(apt.do_sample(3), Err(HealthTestFailure::AdaptiveProportion));
        }
    }
}

/*** Against the pseudocode ***/

/// Section 4.4.1's, over `s`: the index at which it signals a failure.
#[allow(non_snake_case)]
fn repetition_count_by_the_book(s: &[u64], C: u32) -> Option<usize> {
    let mut A = s[0];
    let mut B = 1;
    for (i, &X) in s.iter().enumerate().skip(1) {
        if X == A {
            B += 1;
            if B >= C {
                return Some(i);
            }
        } else {
            A = X;
            B = 1;
        }
    }
    None
}

/// Section 4.4.2's, over each window of `s`, with its check that W-B >= C for a binary source.
#[allow(non_snake_case)]
fn adaptive_proportion_by_the_book(s: &[u64], C: u32, W: usize, binary: bool) -> Option<usize> {
    for (n, w) in s.chunks_exact(W).enumerate() {
        let A = w[0];
        let mut B = 1;
        for (i, &X) in w.iter().enumerate().skip(1) {
            if X == A {
                B += 1;
            }
            if B >= C || (binary && i as u32 + 1 - B >= C) {
                return Some(n * W + i);
            }
        }
    }
    None
}

#[test]
fn both_tests_fail_where_the_pseudocode_does() {
    let bytes = fixed_random_bytes(300 * 4096);
    let (mut rct_failures, mut apt_failures) = (0, 0);
    for (n, chunk) in bytes.chunks_exact(4096).enumerate() {
        let (alphabet, rct, apt) =
            if n % 2 == 0 { (Binary, 13, 560) } else { (NonBinary, 6, 75 + n as u32 % 20) };
        let binary = alphabet == Binary;
        // A bit that is 1 a little more or less than half of the time, or a small value that is
        // often 0.
        let threshold = 124 + (n % 9) as u8;
        let s: Vec<u64> =
            chunk
                .iter()
                .map(|&b| {
                    if binary { (b >= threshold).into() } else { b.saturating_sub(20) as u64 / 24 }
                })
                .collect();
        let by_the_book = repetition_count_by_the_book(&s, rct);
        let mut test = RepetitionCountTest::new(rct).unwrap();
        assert_eq!(s.iter().position(|&s| test.do_sample(s).is_err()), by_the_book);
        rct_failures += by_the_book.is_some() as u32;

        let window = alphabet.window() as usize;
        let by_the_book = adaptive_proportion_by_the_book(&s, apt, window, binary);
        assert_eq!(first_failure((alphabet, apt), s), by_the_book);
        apt_failures += by_the_book.is_some() as u32;
    }
    // Both answers were put to the test.
    assert!((50..250).contains(&rct_failures), "{rct_failures}");
    assert!((50..250).contains(&apt_failures), "{apt_failures}");
}

/*** How often, and what, they catch ***/

/// The bytes never change, so neither does the outcome.
#[test]
fn healthy_noise_passes() {
    let bytes = fixed_random_bytes(1 << 20);
    let mut samples = bytes.iter().map(|&b| Ok(b.into()));
    let c = Cutoffs::from_min_entropy(NonBinary, 8000).unwrap();
    let mut tests = HealthTests::start_up(c, || samples.next().unwrap()).unwrap();
    for sample in samples {
        tests.do_sample(sample.unwrap()).unwrap();
    }

    let mut bits = bytes.iter().flat_map(|b| (0..8).map(move |i| Ok((b >> i & 1).into())));
    let c = Cutoffs::from_min_entropy_and_alpha(Binary, 1000, 30).unwrap();
    let mut tests = HealthTests::start_up(c, || bits.next().unwrap()).unwrap();
    for bit in bits {
        tests.do_sample(bit.unwrap()).unwrap();
    }
}

/// With cutoffs low enough to fail healthy noise, as many windows fail as the binomial distribution
/// has it, within four standard deviations (the expectations are from the same script as
/// `APT_CUTOFFS`). The bytes never change, so neither does the outcome.
#[test]
fn false_positives_come_as_often_as_they_should() {
    const WINDOWS: usize = 8192;
    let bytes = fixed_random_bytes(WINDOWS * 512);
    let c = (NonBinary, 7);
    let failed = bytes
        .chunks_exact(512)
        .filter(|w| first_failure(c, w.iter().map(|&b| b.into())).is_some())
        .count();
    // 8192 Pr(1 + Bin(511, 1/256) >= 7) = 132.8
    assert!((87..=179).contains(&failed), "{failed}");

    let c = (Binary, 545);
    let failed = bytes[..WINDOWS * 128]
        .chunks_exact(128)
        .filter(|w| {
            let bits = w.iter().flat_map(|&b| (0..8).map(move |i| (b >> i & 1).into()));
            first_failure(c, bits).is_some()
        })
        .count();
    // 8192 (Pr(1 + Bin(1023, 1/2) >= 545) + Pr(Bin(1023, 1/2) >= 545)) = 345.5
    assert!((271..=420).contains(&failed), "{failed}");
}

#[test]
fn a_stuck_source_is_caught() {
    let c = Cutoffs::from_min_entropy(NonBinary, 4000).unwrap();
    assert_eq!(c.repetition_count(), 11);
    let reads = Cell::new(0);
    let stuck = HealthTests::start_up(c, || {
        reads.set(reads.get() + 1);
        Ok(0)
    });
    assert_eq!(stuck.unwrap_err(), RCT_FAILED);
    assert_eq!(reads.get(), 11);

    let mut tests = HealthTests::start_up(c, ramp()).unwrap();
    for _ in 0..10 {
        tests.do_sample(99).unwrap();
    }
    assert_eq!(tests.do_sample(99), Err(HealthTestFailure::RepetitionCount));
}

/// A source with one value in four of its samples never repeats it, and has far less than 4 bits
/// a sample.
#[test]
fn a_biased_source_is_caught() {
    let c = Cutoffs::from_min_entropy(NonBinary, 4000).unwrap();
    assert_eq!(c.adaptive_proportion(), 78);
    let biased = |i: u64| if i.is_multiple_of(4) { 7 } else { 100 + i };
    let mut i = 0;
    let caught = HealthTests::start_up(c, || {
        i += 1;
        Ok(biased(i - 1))
    });
    assert_eq!(caught.unwrap_err(), APT_FAILED);
    assert_eq!(i, 4 * 77 + 1);

    // Once it is running, in the first window that begins with the value.
    let mut tests = HealthTests::start_up(c, ramp()).unwrap();
    let failed = (0..512).find_map(|i| tests.do_sample(biased(i)).err().map(|e| (i, e)));
    assert_eq!(failed, Some((4 * 77, HealthTestFailure::AdaptiveProportion)));
}

/*** Start-up, on demand, and after a failure ***/

#[test]
fn start_up_reads_1024_samples_and_tests_them_all() {
    assert_eq!(HealthTests::START_UP_SAMPLES, 1024);
    let c = cutoffs(NonBinary, 3, 512);
    // Stuck from the sample `from` on.
    let start_up = |from: u64| {
        let mut reads = 0;
        let outcome = HealthTests::start_up(c, || {
            reads += 1;
            Ok(if reads > from { 0 } else { reads })
        });
        (outcome, reads)
    };
    let (outcome, reads) = start_up(u64::MAX);
    assert!(outcome.is_ok());
    assert_eq!(reads, 1024);
    // The 1024th sample is the third in a row.
    let (outcome, reads) = start_up(1021);
    assert_eq!(outcome.unwrap_err(), RCT_FAILED);
    assert_eq!(reads, 1024);
    // It is the second: the run goes on into the continuous tests.
    let mut tests = start_up(1022).0.unwrap();
    assert_eq!(tests.do_sample(0), Err(HealthTestFailure::RepetitionCount));
    let mut tests = start_up(1022).0.unwrap();
    tests.do_sample(1).unwrap();
    tests.do_sample(0).unwrap();
}

/// 1024 samples are whole windows, so the first sample after them begins one.
#[test]
fn start_up_ends_with_a_window() {
    for (alphabet, cutoff) in [(NonBinary, 20), (Binary, 600)] {
        let mut i = 0;
        let alternating = || {
            i += 1;
            Ok(if alphabet == Binary { (i + 1) % 2 } else { i })
        };
        let mut tests =
            HealthTests::start_up(cutoffs(alphabet, cutoff + 1, cutoff), alternating).unwrap();
        for _ in 1..cutoff {
            tests.do_sample(0).unwrap();
        }
        assert_eq!(tests.do_sample(0), Err(HealthTestFailure::AdaptiveProportion));
    }
}

#[test]
fn an_error_reading_the_source_ends_the_start_up_test() {
    let c = Cutoffs::from_min_entropy(NonBinary, 4000).unwrap();
    let mut healthy = ramp();
    let mut reads = 0;
    let outcome = HealthTests::start_up(c, || {
        reads += 1;
        if reads == 100 { Err(EntropySourceError::Unavailable) } else { healthy() }
    });
    assert_eq!(outcome.unwrap_err(), EntropySourceError::Unavailable);
    assert_eq!(reads, 100);
}

#[test]
fn on_demand_runs_the_start_up_test_again() {
    let c = cutoffs(NonBinary, 6, 62);
    let mut tests = HealthTests::start_up(c, ramp()).unwrap();
    let mut healthy = ramp();
    let mut reads = 0;
    tests
        .test_on_demand(|| {
            reads += 1;
            healthy()
        })
        .unwrap();
    assert_eq!(reads, 1024);

    // As at start-up, the first of its samples begins a window, wherever the continuous tests' own
    // has got to: 62 in the 123 samples from it.
    for sample in 0..300 {
        tests.do_sample(1000 + sample).unwrap();
    }
    let mut reads = 0;
    let outcome = tests.test_on_demand(|| {
        reads += 1;
        Ok(if reads % 2 == 1 { 7 } else { reads })
    });
    assert_eq!(outcome, Err(APT_FAILED));
    assert_eq!(reads, 123);
    // The failure is the continuous tests' too.
    assert_eq!(tests.do_sample(1), Err(HealthTestFailure::AdaptiveProportion));

    let mut tests = HealthTests::start_up(c, ramp()).unwrap();
    assert_eq!(tests.test_on_demand(|| Ok(9)), Err(RCT_FAILED));
    assert_eq!(tests.do_sample(1), Err(HealthTestFailure::RepetitionCount));
}

/// The continuous tests see every sample the on-demand test reads, completed or not.
#[test]
fn an_on_demand_test_does_not_interrupt_the_continuous_tests() {
    let c = cutoffs(NonBinary, 6, 62);
    // A run that goes on through it: two before, and the 4th of its samples the 6th.
    let mut tests = HealthTests::start_up(c, ramp()).unwrap();
    tests.do_sample(9).unwrap();
    tests.do_sample(9).unwrap();
    let mut reads = 0;
    let outcome = tests.test_on_demand(|| {
        reads += 1;
        Ok(9)
    });
    assert_eq!(outcome, Err(RCT_FAILED));
    assert_eq!(reads, 4);

    // `samples` read by on-demand tests that an error ends after every 4, and how many it took.
    let interrupted = |samples: &dyn Fn(u64) -> u64| {
        let mut tests = HealthTests::start_up(c, ramp()).unwrap();
        let mut read = 0;
        for _ in 0..1000 {
            let mut left = 4;
            let outcome = tests.test_on_demand(|| {
                if left == 0 {
                    return Err(EntropySourceError::Unavailable);
                }
                left -= 1;
                read += 1;
                Ok(samples(read))
            });
            if outcome != Err(EntropySourceError::Unavailable) {
                return (outcome, read);
            }
        }
        unreachable!("the tests caught nothing in {read} samples");
    };
    assert_eq!(interrupted(&|_| 9), (Err(RCT_FAILED), 6));
    let biased = |i: u64| if i % 2 == 1 { 7 } else { 1000 + i };
    assert_eq!(interrupted(&biased), (Err(APT_FAILED), 123));

    // A window goes on through a completed one, which is two windows long.
    let mut tests = HealthTests::start_up(c, ramp()).unwrap();
    tests.do_sample(200).unwrap();
    tests.test_on_demand(ramp()).unwrap();
    for i in 0..511 {
        tests.do_sample(1000 + i).unwrap();
    }
    for i in 0..61 {
        tests.do_sample(200).unwrap();
        tests.do_sample(300 + i).unwrap();
    }
    assert_eq!(tests.do_sample(200), Err(HealthTestFailure::AdaptiveProportion));
}

#[test]
fn a_failure_ends_only_with_new_tests() {
    let c = cutoffs(NonBinary, 6, 62);
    let fail = |period: u64| {
        let mut tests = HealthTests::start_up(c, ramp()).unwrap();
        let failure = (1..1000u64).find_map(|i| {
            tests.do_sample(if i.is_multiple_of(period) { 1000 + i } else { 1 }).err()
        });
        (tests, failure)
    };
    for (period, failure) in
        [(u64::MAX, HealthTestFailure::RepetitionCount), (2, HealthTestFailure::AdaptiveProportion)]
    {
        let (mut tests, failed) = fail(period);
        assert_eq!(failed, Some(failure));
        // Healthy samples, samples that the other test would fail, and the on-demand test.
        for sample in (0..2000).chain([5; 2000]) {
            assert_eq!(tests.do_sample(sample), Err(failure));
        }
        let outcome = tests.test_on_demand(|| unreachable!("a failed source is not read"));
        assert_eq!(outcome, Err(failure.into()));
        assert_eq!(tests.do_sample(0), Err(failure));

        tests = HealthTests::start_up(c, ramp()).unwrap();
        for sample in 0..2000 {
            tests.do_sample(sample).unwrap();
        }
    }
}

/*** In a source ***/

/// A device that can be made to stick.
struct Device<'a> {
    stuck: &'a Cell<bool>,
    reads: &'a Cell<u64>,
}

impl Device<'_> {
    fn read_sample(&mut self) -> u8 {
        self.reads.set(self.reads.get() + 1);
        if self.stuck.get() { 0xff } else { (self.reads.get() * 37) as u8 }
    }
}

struct NoiseSource<'a> {
    device: Device<'a>,
    tests: HealthTests,
}

impl EntropySource for NoiseSource<'_> {
    fn get_entropy_out(
        &mut self,
        min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        let len = min_entropy_bits.div_ceil(4);
        for byte in &mut out[..len] {
            *byte = self.device.read_sample();
            self.tests.do_sample((*byte).into())?;
        }
        Ok(EntropySupplied { len, entropy_bits: 4 * len })
    }
}

#[test]
fn a_failed_test_ends_the_drbg_over_the_source() {
    let (stuck, reads) = (Cell::new(false), Cell::new(0));
    let mut device = Device { stuck: &stuck, reads: &reads };
    let c = Cutoffs::from_min_entropy(NonBinary, 4000).unwrap();
    let tests = HealthTests::start_up(c, || Ok(device.read_sample().into())).unwrap();
    let source = NoiseSource { device, tests };
    let mut drbg =
        ReseedingDRBG::<HashDRBG_SHA256, _>::new(source, b"", ReseedPolicy::EndOfSeedLife).unwrap();
    let mut out = [0u8; 32];
    drbg.next_bytes_out(&mut out).unwrap();
    drbg.reseed_now(b"").unwrap();

    stuck.set(true);
    let before = reads.get();
    assert_eq!(drbg.reseed_now(b""), Err(RNGError::EntropySourceError(RCT_FAILED)));
    assert_eq!(reads.get(), before + 11);
    // The device recovers, and neither asks it again.
    stuck.set(false);
    assert_eq!(drbg.reseed_now(b""), Err(RNGError::EntropySourceError(RCT_FAILED)));
    assert_eq!(drbg.next_bytes_out(&mut out), Err(RNGError::EntropySourceError(RCT_FAILED)));
    assert_eq!(reads.get(), before + 11);
}

#[test]
fn nothing_shows_a_sample() {
    const SAMPLE: u64 = 7_203_915;
    let c = cutoffs(NonBinary, 6, 62);
    let mut tests = HealthTests::start_up(c, ramp()).unwrap();
    for _ in 0..5 {
        tests.do_sample(SAMPLE).unwrap();
    }
    let shown = format!("{tests:?}");
    assert!(shown.contains("<redacted>") && !shown.contains("7203915"), "{shown}");
    let failure = tests.do_sample(SAMPLE).unwrap_err();
    assert_eq!(failure.to_string(), "the noise source failed the Repetition Count Test");
    assert_eq!(EntropySourceError::from(failure), RCT_FAILED);
    let failure = HealthTestFailure::AdaptiveProportion;
    assert_eq!(failure.to_string(), "the noise source failed the Adaptive Proportion Test");
    assert_eq!(EntropySourceError::from(failure), APT_FAILED);
    assert!(EntropySourceError::from(failure).is_catastrophic());
}

/// Less where a `u64` is aligned to 4 bytes, as on 32-bit x86.
#[test]
fn health_tests_are_at_most_72_bytes() {
    assert!(size_of::<HealthTests>() <= 72);
}
