//! A dudect-style timing test (Reparaz, Balasch and Verbauwhede, "Dude, is my code constant
//! time?", 2017) of FrodoKEM's decapsulation and key generation, in both modules of
//! bouncycastle-pqc. Each test times one operation over inputs of two classes, chosen at random
//! for every measurement from a seeded generator: class 0 a fixed input, class 1 another. Before
//! each measurement the class's input is put in place, untimed; then the operation alone is
//! timed with `Instant`. Welch's t-test compares the two classes' times, over all of them and
//! again over those below each of several percentiles of the pooled times, since the upper tail
//! is mostly interrupts and other noise. A |t| at or above `T_LEAK` is a leak.
//!
//! The tests, for each form (`std`, `pqc::frodokem`; `low`, `pqc::frodokem_lowmemory`):
//!
//!   decaps-random   decapsulation of a fixed valid ciphertext against uniformly random ones,
//!                   which take the implicit rejection path.
//!   decaps-valid    a fixed valid ciphertext against others, valid under the same key, drawn
//!                   from a pool.
//!   keygen          `KeyPairFromSeed::from_seed_out` of a fixed seed against random seeds.
//!
//! and the controls, which must be flagged, or a pass shows nothing:
//!
//!   control-compare  a comparison that stops at the first differing byte, of a ciphertext-sized
//!                    secret against itself (class 0) or random bytes (class 1).
//!   control-decaps   std decapsulation as in decaps-random, then `LEAK_PASSES` of the same
//!                    comparison of the ciphertext against the fixed one: a leak of about 1% of
//!                    a decapsulation, under the noise of a real one.
//!
//!   frodokem_timing_harness [--sets 976shake,..|all] [--measurements N] [--seed S]
#![forbid(unsafe_code)]

use bouncycastle_core::hazmat::do_hazardous_operations;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::{frodokem as std_form, frodokem_lowmemory as low_form};
use std::hint::black_box;
use std::time::Instant;

/// dudect's threshold: a |t| at or above it is a leak.
const T_LEAK: f64 = 4.5;
/// Above this the evidence is overwhelming.
const T_STRONG: f64 = 10.0;
/// Untimed-for-the-result measurements before each test.
const WARMUP: usize = 100;
/// Early-exit comparisons control-decaps adds: one is below a laptop's noise at the default count.
const LEAK_PASSES: usize = 8;
/// Valid ciphertexts other than the fixed one, for decaps-valid.
const POOL: usize = 32;

/// Each test's name and largest |t|.
type Results = Vec<(String, f64)>;

/// SplitMix64: the class choice and the random inputs. Neither need be unpredictable.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    fn class(&mut self) -> usize {
        (self.next_u64() >> 63) as usize
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// `bytes` as a seed of the parameter set's strength.
fn seed<const N: usize>(bytes: &[u8; N], strength: SecurityStrength) -> KeyMaterial<N> {
    let mut seed = KeyMaterial::<N>::new();
    do_hazardous_operations(&mut seed, |seed| {
        seed.set_bytes_as_type(bytes, KeyType::Seed)?;
        seed.set_security_strength(strength)
    })
    .expect("a full-length seed takes the parameter set's strength");
    seed
}

/// The time `f` takes, in nanoseconds.
fn timed(f: impl FnOnce()) -> u64 {
    let start = Instant::now();
    f();
    start.elapsed().as_nanos() as u64
}

/// `n` measurements after the warm-up: `step(class, rng)` puts the class's input in place and
/// returns the time of the operation on it.
fn measure(
    n: usize,
    rng: &mut SplitMix64,
    mut step: impl FnMut(usize, &mut SplitMix64) -> u64,
) -> Vec<(usize, u64)> {
    for _ in 0..WARMUP {
        let class = rng.class();
        step(class, rng);
    }
    (0..n)
        .map(|_| {
            let class = rng.class();
            (class, step(class, rng))
        })
        .collect()
}

/// Welch's t over the samples no longer than `limit`, and the count of each class.
fn welch(samples: &[(usize, u64)], limit: u64) -> (f64, [usize; 2]) {
    let mut n = [0usize; 2];
    let mut sum = [0f64; 2];
    for &(c, x) in samples.iter().filter(|s| s.1 <= limit) {
        n[c] += 1;
        sum[c] += x as f64;
    }
    if n[0] < 2 || n[1] < 2 {
        return (0.0, n);
    }
    let mean = [sum[0] / n[0] as f64, sum[1] / n[1] as f64];
    let mut ss = [0f64; 2];
    for &(c, x) in samples.iter().filter(|s| s.1 <= limit) {
        ss[c] += (x as f64 - mean[c]).powi(2);
    }
    let var = [ss[0] / (n[0] - 1) as f64, ss[1] / (n[1] - 1) as f64];
    let se = (var[0] / n[0] as f64 + var[1] / n[1] as f64).sqrt();
    let t = if se > 0.0 { (mean[0] - mean[1]) / se } else { 0.0 };
    (t, n)
}

/// dudect's crop percentiles, 1 - 0.5^(10 (i + 1) / K), at K = 5.
fn crops() -> [f64; 5] {
    std::array::from_fn(|i| 1.0 - 0.5f64.powf(10.0 * (i + 1) as f64 / 5.0))
}

/// Prints one test's line and returns its largest |t|.
fn report(name: &str, samples: &[(usize, u64)]) -> f64 {
    let mut sorted: Vec<u64> = samples.iter().map(|s| s.1).collect();
    sorted.sort_unstable();
    let median = |c: usize| {
        let mut v: Vec<u64> = samples.iter().filter(|s| s.0 == c).map(|s| s.1).collect();
        v.sort_unstable();
        v.get(v.len() / 2).copied().unwrap_or(0) as f64 / 1000.0
    };
    let (t_all, n) = welch(samples, u64::MAX);
    let mut ts = vec![t_all];
    for p in crops() {
        let at = ((p * sorted.len() as f64) as usize).min(sorted.len() - 1);
        ts.push(welch(samples, sorted[at]).0);
    }
    let max = ts.iter().fold(0f64, |m, t| m.max(t.abs()));
    let verdict = if max >= T_STRONG {
        "LEAK"
    } else if max >= T_LEAK {
        "leak?"
    } else {
        "ok"
    };
    let ts: Vec<String> = ts.iter().map(|t| format!("{t:>7.2}")).collect();
    println!(
        "{name:<28} {:>6} {:>6} {:>10.1} {:>10.1} {}  {max:>7.2}  {verdict}",
        n[0],
        n[1],
        median(0),
        median(1),
        ts.join(" ")
    );
    max
}

/// An early-exit comparison: the leak the controls plant.
fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
    for (x, y) in a.iter().zip(b) {
        if black_box(*x) != *y {
            return false;
        }
    }
    true
}

/// The fixtures of one parameter set, made with the standard form: the fixed seed, and valid
/// ciphertexts under its key with their shared secrets, the first the fixed one.
struct Fixtures<const CT: usize, const SS: usize, const KG: usize> {
    seed: [u8; KG],
    cts: Vec<Box<[u8; CT]>>,
    sss: Vec<[u8; SS]>,
}

fn fixtures<
    P,
    const PK: usize,
    const CT: usize,
    const SS: usize,
    const KG: usize,
    const ENC: usize,
>(
    rng: &mut SplitMix64,
) -> Fixtures<CT, SS, KG>
where
    P: PublicKeyLen<PK>
        + CiphertextLen<CT>
        + SharedSecretLen<SS>
        + KeyGenRandomnessLen<KG>
        + EncapsRandomnessLen<ENC>,
{
    let mut s = [0u8; KG];
    rng.fill(&mut s);
    let (pk, _) = std_form::FrodoKEMPrivateKey::<P>::from_seed(&seed(&s, P::MAX_SECURITY_STRENGTH))
        .expect("keygen");
    let (mut cts, mut sss) = (Vec::new(), Vec::new());
    for _ in 0..=POOL {
        let mut rnd = [0u8; ENC];
        rng.fill(&mut rnd);
        let (ct, ss) = pk
            .encaps_with_randomness(&seed(&rnd, P::MAX_SECURITY_STRENGTH))
            .expect("encaps");
        cts.push(Box::new(ct));
        sss.push(ss.ref_to_bytes().try_into().expect("a shared secret of SS bytes"));
    }
    Fixtures { seed: s, cts, sss }
}

/// Runs a form's three tests; returns each name and largest |t|.
fn run_form<K, const CT: usize, const SS: usize, const KG: usize>(
    label: &str,
    f: &Fixtures<CT, SS, KG>,
    strength: SecurityStrength,
    n: usize,
    rng: &mut SplitMix64,
) -> Results
where
    K: KeyPairFromSeed<KG> + DecapsulatingKey<(), CT, SS>,
    K::Error: std::fmt::Debug,
{
    let mut sk = Box::new(K::zeroized());
    K::from_seed_out(&seed(&f.seed, strength), &mut sk).expect("keygen");
    let mut ss = KeyMaterial::<SS>::new();
    for (ct, expected) in f.cts.iter().zip(&f.sss) {
        sk.decaps_out(ct, (), &mut ss).expect("decaps");
        assert_eq!(ss.ref_to_bytes(), expected, "{label}: a valid ciphertext was rejected");
    }

    let mut out = Vec::new();
    let mut buf = Box::new([0u8; CT]);

    let name = format!("{label}-decaps-random");
    let samples = measure(n, rng, |class, rng| {
        if class == 0 {
            buf.copy_from_slice(&f.cts[0][..]);
        } else {
            rng.fill(&mut buf[..]);
        }
        timed(|| {
            black_box(sk.decaps_out(black_box(&buf), (), &mut ss)).expect("decaps");
        })
    });
    out.push((name.clone(), report(&name, &samples)));

    let name = format!("{label}-decaps-valid");
    let samples = measure(n, rng, |class, rng| {
        let i = if class == 0 { 0 } else { 1 + rng.below(POOL) };
        buf.copy_from_slice(&f.cts[i][..]);
        timed(|| {
            black_box(sk.decaps_out(black_box(&buf), (), &mut ss)).expect("decaps");
        })
    });
    out.push((name.clone(), report(&name, &samples)));

    let name = format!("{label}-keygen");
    let mut s = [0u8; KG];
    let samples = measure(n, rng, |class, rng| {
        if class == 0 {
            s = f.seed;
        } else {
            rng.fill(&mut s);
        }
        let km = seed(&s, strength);
        timed(|| {
            K::from_seed_out(black_box(&km), &mut sk).expect("keygen");
        })
    });
    out.push((name.clone(), report(&name, &samples)));
    out
}

/// The two controls, over the set's standard form.
fn run_controls<P, const CT: usize, const SS: usize, const KG: usize>(
    label: &str,
    f: &Fixtures<CT, SS, KG>,
    n: usize,
    rng: &mut SplitMix64,
) -> Results
where
    P: KeyGenRandomnessLen<KG>,
    std_form::FrodoKEMPrivateKey<P>: DecapsulatingKey<(), CT, SS>,
{
    let mut out = Vec::new();
    let mut buf = Box::new([0u8; CT]);
    let secret = &f.cts[0];

    let name = format!("{label}-control-compare");
    let samples = measure(n, rng, |class, rng| {
        if class == 0 {
            buf.copy_from_slice(&secret[..]);
        } else {
            rng.fill(&mut buf[..]);
        }
        timed(|| {
            black_box(leaky_eq(black_box(&secret[..]), &buf[..]));
        })
    });
    out.push((name.clone(), report(&name, &samples)));

    let mut sk = Box::new(std_form::FrodoKEMPrivateKey::<P>::zeroized());
    let km = seed(&f.seed, P::MAX_SECURITY_STRENGTH);
    std_form::FrodoKEMPrivateKey::<P>::from_seed_out(&km, &mut sk).expect("keygen");
    let mut ss = KeyMaterial::<SS>::new();
    let name = format!("{label}-control-decaps");
    let samples = measure(n, rng, |class, rng| {
        if class == 0 {
            buf.copy_from_slice(&secret[..]);
        } else {
            rng.fill(&mut buf[..]);
        }
        timed(|| {
            black_box(sk.decaps_out(black_box(&buf), (), &mut ss)).expect("decaps");
            for _ in 0..LEAK_PASSES {
                black_box(leaky_eq(black_box(&secret[..]), &buf[..]));
            }
        })
    });
    out.push((name.clone(), report(&name, &samples)));
    out
}

/// The tests and controls of one set; returns (tests, controls).
fn run_set<
    P,
    const PK: usize,
    const CT: usize,
    const SS: usize,
    const KG: usize,
    const ENC: usize,
>(
    set: &str,
    n: usize,
    rng: &mut SplitMix64,
) -> (Results, Results)
where
    P: PublicKeyLen<PK>
        + CiphertextLen<CT>
        + SharedSecretLen<SS>
        + KeyGenRandomnessLen<KG>
        + EncapsRandomnessLen<ENC>,
    std_form::FrodoKEMPrivateKey<P>: KeyPairFromSeed<KG> + DecapsulatingKey<(), CT, SS>,
    low_form::FrodoKEMSeedPrivateKey<P>: KeyPairFromSeed<KG> + DecapsulatingKey<(), CT, SS>,
    <std_form::FrodoKEMPrivateKey<P> as bouncycastle_core::traits::KeyPairGenerator>::Error:
        std::fmt::Debug,
    <low_form::FrodoKEMSeedPrivateKey<P> as bouncycastle_core::traits::KeyPairGenerator>::Error:
        std::fmt::Debug,
{
    let f = fixtures::<P, PK, CT, SS, KG, ENC>(rng);
    let strength = P::MAX_SECURITY_STRENGTH;
    let mut tests = run_form::<std_form::FrodoKEMPrivateKey<P>, CT, SS, KG>(
        &format!("{set}.std"),
        &f,
        strength,
        n,
        rng,
    );
    tests.extend(run_form::<low_form::FrodoKEMSeedPrivateKey<P>, CT, SS, KG>(
        &format!("{set}.low"),
        &f,
        strength,
        n,
        rng,
    ));
    let controls = run_controls::<P, CT, SS, KG>(set, &f, n, rng);
    (tests, controls)
}

macro_rules! run_for {
    ($p:ty, $set:expr, $n:expr, $rng:expr) => {
        run_set::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($set, $n, $rng)
    };
}

const ALL_SETS: &str = "976shake,976aes,1344shake,1344aes,e976shake,e976aes,e1344shake,e1344aes";

fn main() {
    let mut sets = String::from("976shake");
    let mut n: usize = 10_000;
    let mut seed_value: u64 = 1;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().unwrap_or_else(|| panic!("{arg} takes a value"));
        match arg.as_str() {
            "--sets" => sets = value,
            "--measurements" => n = value.parse().expect("--measurements N"),
            "--seed" => seed_value = value.parse().expect("--seed S"),
            _ => panic!(
                "usage: frodokem_timing_harness [--sets a,b|all] [--measurements N] [--seed S]"
            ),
        }
    }
    if sets == "all" {
        sets = ALL_SETS.into();
    }
    let mut rng = SplitMix64(seed_value);

    println!("{n} measurements per test after {WARMUP} of warm-up; seed {seed_value}; times in us");
    let crop_heads: Vec<String> =
        crops().iter().map(|p| format!("{:>7}", format!("<{:.1}%", p * 100.0))).collect();
    println!(
        "{:<28} {:>6} {:>6} {:>10} {:>10} {:>7} {}  {:>7}  verdict",
        "test",
        "n0",
        "n1",
        "median0",
        "median1",
        "t all",
        crop_heads.join(" "),
        "max|t|"
    );

    let (mut tests, mut controls) = (Vec::new(), Vec::new());
    for set in sets.split(',') {
        let (t, c) = match set {
            "976shake" => run_for!(FrodoKEM976SHAKEParams, set, n, &mut rng),
            "976aes" => run_for!(FrodoKEM976AESParams, set, n, &mut rng),
            "1344shake" => run_for!(FrodoKEM1344SHAKEParams, set, n, &mut rng),
            "1344aes" => run_for!(FrodoKEM1344AESParams, set, n, &mut rng),
            "e976shake" => run_for!(eFrodoKEM976SHAKEParams, set, n, &mut rng),
            "e976aes" => run_for!(eFrodoKEM976AESParams, set, n, &mut rng),
            "e1344shake" => run_for!(eFrodoKEM1344SHAKEParams, set, n, &mut rng),
            "e1344aes" => run_for!(eFrodoKEM1344AESParams, set, n, &mut rng),
            _ => panic!("unknown set {set}; the sets are {ALL_SETS}"),
        };
        tests.extend(t);
        controls.extend(c);
    }

    let mut status = 0;
    for (name, t) in &tests {
        if *t >= T_LEAK {
            println!(
                "FAIL {name}: max |t| {t:.2} >= {T_LEAK}: a timing difference between the classes"
            );
            status = 1;
        }
    }
    for (name, t) in &controls {
        if *t >= T_LEAK {
            println!("ok   {name}: flagged, max |t| {t:.2}");
        } else {
            println!(
                "FAIL {name}: max |t| {t:.2} < {T_LEAK}: the planted leak was not detected, so a pass shows nothing"
            );
            status = 1;
        }
    }
    println!(
        "{} tests, {} controls: {}",
        tests.len(),
        controls.len(),
        if status == 0 { "PASS" } else { "FAIL" }
    );
    std::process::exit(status);
}
