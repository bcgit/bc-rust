use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{OneShotSigningKey, OneShotVerifyingKey};
use bouncycastle_pqc::slhdsa::{
    SLHDSA, SLHDSA_SHA2_128fParams, SLHDSA_SHA2_128sParams, SLHDSA_SHA2_192fParams,
    SLHDSA_SHA2_192sParams, SLHDSA_SHA2_256fParams, SLHDSA_SHA2_256sParams,
    SLHDSA_SHAKE_128fParams, SLHDSA_SHAKE_128sParams, SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192sParams, SLHDSA_SHAKE_256fParams, SLHDSA_SHAKE_256sParams, SLHDSAParams,
    SLHDSATrait, SignatureLen,
};
use criterion::criterion_main;
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, SamplingMode, Throughput, criterion_group};
use std::hint::black_box;
use std::time::Duration;

// HashSLH-DSA is not benched separately: it runs the same slh_sign_internal / slh_verify_internal
// over a hash of the message, which is negligible beside them.

const MSG: &[u8] = b"The quick brown fox jumped over the lazy dog";

/// The number of distinct signatures each verify bench cycles through.
const VERIFY_SIGS: usize = 4;

/// Key generation and signing take from a millisecond to over a second, so they take the minimum
/// sample count in a window that fits ten `s`-set signatures, and for the `s` sets every sample
/// the same length (criterion's advice for long benches).
fn configure<P: SLHDSAParams>(group: &mut BenchmarkGroup<WallTime>, slow_op: bool) {
    if slow_op {
        let mode = if P::ALG_NAME.ends_with('s') { SamplingMode::Flat } else { SamplingMode::Auto };
        group.sample_size(10).measurement_time(Duration::from_secs(15)).sampling_mode(mode);
    } else {
        group
            .sample_size(100)
            .measurement_time(Duration::from_secs(5))
            .sampling_mode(SamplingMode::Auto);
    }
}

/// A 96-byte counting seed: SK.seed, SK.prf and PK.seed differ for every 𝑛, and bumping the first
/// byte gives a new key pair.
fn seed() -> [u8; 96] {
    core::array::from_fn(|i| i as u8)
}

fn keygen<P: SLHDSAParams>(group: &mut BenchmarkGroup<WallTime>) {
    configure::<P>(group, true);
    let mut seed = seed();
    group.bench_function(P::ALG_NAME, |b| {
        b.iter(|| {
            black_box(SLHDSA::<P>::keygen(&mut FixedSeedRNG::new(seed)).unwrap());
            seed[0] = seed[0].wrapping_add(1);
        })
    });
}

fn sign<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize>(group: &mut BenchmarkGroup<WallTime>) {
    configure::<P>(group, true);
    let (_pk, sk) = SLHDSA::<P>::keygen(&mut FixedSeedRNG::new(seed())).unwrap();
    let mut sig = Box::new([0u8; SIG_LEN]);
    // 𝑎𝑑𝑑𝑟𝑛𝑑, bumped each time so that each signature walks a different path through the trees.
    // The first byte, which every set draws: 𝑎𝑑𝑑𝑟𝑛𝑑 is the first 𝑛 bytes of the seed.
    let mut addrnd = [0u8; 32];
    group.bench_function(P::ALG_NAME, |b| {
        b.iter(|| {
            sk.sign_out(MSG, &[], &mut FixedSeedRNG::new(addrnd), &mut sig).unwrap();
            black_box(&sig);
            addrnd[0] = addrnd[0].wrapping_add(1);
        })
    });
}

fn verify<P: SignatureLen<SIG_LEN>, const SIG_LEN: usize>(group: &mut BenchmarkGroup<WallTime>) {
    configure::<P>(group, false);
    let (pk, sk) = SLHDSA::<P>::keygen(&mut FixedSeedRNG::new(seed())).unwrap();
    // Signatures under different contexts, made outside the timing loop.
    let sigs: Vec<(Box<[u8; SIG_LEN]>, [u8; 1])> = (0..VERIFY_SIGS as u8)
        .map(|ctx| {
            let mut sig = Box::new([0u8; SIG_LEN]);
            sk.sign_out(MSG, &[ctx], &mut FixedSeedRNG::new([ctx; 32]), &mut sig).unwrap();
            (sig, [ctx])
        })
        .collect();
    group.bench_function(P::ALG_NAME, |b| {
        b.iter(|| {
            for (sig, ctx) in &sigs {
                black_box(pk.verify(MSG, ctx, sig.as_slice())).unwrap();
            }
        })
    });
}

fn bench_slhdsa_keygen(c: &mut Criterion) {
    let mut group = c.benchmark_group("KeyGen");
    group.throughput(Throughput::Elements(1));

    keygen::<SLHDSA_SHA2_128sParams>(&mut group);
    keygen::<SLHDSA_SHA2_128fParams>(&mut group);
    keygen::<SLHDSA_SHA2_192sParams>(&mut group);
    keygen::<SLHDSA_SHA2_192fParams>(&mut group);
    keygen::<SLHDSA_SHA2_256sParams>(&mut group);
    keygen::<SLHDSA_SHA2_256fParams>(&mut group);
    keygen::<SLHDSA_SHAKE_128sParams>(&mut group);
    keygen::<SLHDSA_SHAKE_128fParams>(&mut group);
    keygen::<SLHDSA_SHAKE_192sParams>(&mut group);
    keygen::<SLHDSA_SHAKE_192fParams>(&mut group);
    keygen::<SLHDSA_SHAKE_256sParams>(&mut group);
    keygen::<SLHDSA_SHAKE_256fParams>(&mut group);

    group.finish();
}

fn bench_slhdsa_sign(c: &mut Criterion) {
    let mut group = c.benchmark_group("Sign");
    group.throughput(Throughput::Elements(1));

    sign::<SLHDSA_SHA2_128sParams, { SLHDSA_SHA2_128sParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHA2_128fParams, { SLHDSA_SHA2_128fParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHA2_192sParams, { SLHDSA_SHA2_192sParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHA2_192fParams, { SLHDSA_SHA2_192fParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHA2_256sParams, { SLHDSA_SHA2_256sParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHA2_256fParams, { SLHDSA_SHA2_256fParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHAKE_128sParams, { SLHDSA_SHAKE_128sParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHAKE_128fParams, { SLHDSA_SHAKE_128fParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHAKE_192sParams, { SLHDSA_SHAKE_192sParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHAKE_192fParams, { SLHDSA_SHAKE_192fParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHAKE_256sParams, { SLHDSA_SHAKE_256sParams::SIG_LEN }>(&mut group);
    sign::<SLHDSA_SHAKE_256fParams, { SLHDSA_SHAKE_256fParams::SIG_LEN }>(&mut group);

    group.finish();
}

fn bench_slhdsa_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("Verify");
    group.throughput(Throughput::Elements(VERIFY_SIGS as u64));

    verify::<SLHDSA_SHA2_128sParams, { SLHDSA_SHA2_128sParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHA2_128fParams, { SLHDSA_SHA2_128fParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHA2_192sParams, { SLHDSA_SHA2_192sParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHA2_192fParams, { SLHDSA_SHA2_192fParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHA2_256sParams, { SLHDSA_SHA2_256sParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHA2_256fParams, { SLHDSA_SHA2_256fParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHAKE_128sParams, { SLHDSA_SHAKE_128sParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHAKE_128fParams, { SLHDSA_SHAKE_128fParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHAKE_192sParams, { SLHDSA_SHAKE_192sParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHAKE_192fParams, { SLHDSA_SHAKE_192fParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHAKE_256sParams, { SLHDSA_SHAKE_256sParams::SIG_LEN }>(&mut group);
    verify::<SLHDSA_SHAKE_256fParams, { SLHDSA_SHAKE_256fParams::SIG_LEN }>(&mut group);

    group.finish();
}

criterion_group!(benches, bench_slhdsa_keygen, bench_slhdsa_sign, bench_slhdsa_verify);
criterion_main!(benches);
