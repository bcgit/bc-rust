use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem_lowmemory::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMSeedPrivateKey,
    KeyGenRandomnessLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Each operation takes milliseconds, so a sample is one call and a set gets ten samples.
const SAMPLE_SIZE: usize = 10;

fn seed<const N: usize>() -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| i as u8);
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
}

/// Encapsulation randomness, fixed so that the RNG is not timed.
fn randomness<const N: usize>() -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(167).wrapping_add(13));
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap()
}

fn keygen<P: FrodoKEMParams + KeyGenRandomnessLen<KG_LEN>, const KG_LEN: usize>(
    group: &mut BenchmarkGroup<WallTime>,
) {
    let seed = seed::<KG_LEN>();
    group.bench_function(format!("{}_lowmemory", P::ALG_NAME), |b| {
        b.iter(|| black_box(FrodoKEMSeedPrivateKey::<P>::from_seed(&seed)).unwrap())
    });
}

fn encaps<P, const KG_LEN: usize, const ENC_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(
    group: &mut BenchmarkGroup<WallTime>,
) where
    P: FrodoKEMParams
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    let (pk, _sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>()).unwrap();
    let rnd = randomness::<ENC_LEN>();
    group.bench_function(format!("{}_lowmemory", P::ALG_NAME), |b| {
        b.iter(|| {
            black_box::<([u8; CT_LEN], KeyMaterial<SS_LEN>)>(
                pk.encaps_with_randomness(&rnd).unwrap(),
            )
        })
    });
}

fn decaps<P, const KG_LEN: usize, const ENC_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(
    group: &mut BenchmarkGroup<WallTime>,
) where
    P: FrodoKEMParams
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    let (pk, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed::<KG_LEN>()).unwrap();
    let (ct, _ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        pk.encaps_with_randomness(&randomness::<ENC_LEN>()).unwrap();
    group.bench_function(format!("{}_lowmemory", P::ALG_NAME), |b| {
        b.iter(|| black_box(DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ())).unwrap())
    });
}

/// Runs `$f` on all eight parameter sets, with the lengths it takes.
macro_rules! on_sets {
    ($f:ident, $group:expr, $($c:ident),*) => {
        on_sets!(@set FrodoKEM976SHAKEParams, $f, $group, $($c),*);
        on_sets!(@set FrodoKEM1344SHAKEParams, $f, $group, $($c),*);
        on_sets!(@set eFrodoKEM976SHAKEParams, $f, $group, $($c),*);
        on_sets!(@set eFrodoKEM1344SHAKEParams, $f, $group, $($c),*);
        on_sets!(@set FrodoKEM976AESParams, $f, $group, $($c),*);
        on_sets!(@set FrodoKEM1344AESParams, $f, $group, $($c),*);
        on_sets!(@set eFrodoKEM976AESParams, $f, $group, $($c),*);
        on_sets!(@set eFrodoKEM1344AESParams, $f, $group, $($c),*);
    };
    (@set $p:ty, $f:ident, $group:expr, $($c:ident),*) => {
        $f::<$p, $({ <$p as FrodoKEMParams>::$c }),*>($group)
    };
}

fn bench_frodokem_keygen(c: &mut Criterion) {
    let mut group = c.benchmark_group("KeyGen");
    group.sample_size(SAMPLE_SIZE);
    on_sets!(keygen, &mut group, KEYGEN_RND_LEN);
    group.finish();
}

fn bench_frodokem_encaps(c: &mut Criterion) {
    let mut group = c.benchmark_group("Encaps");
    group.sample_size(SAMPLE_SIZE);
    on_sets!(encaps, &mut group, KEYGEN_RND_LEN, ENCAPS_RND_LEN, CT_LEN, SS_LEN);
    group.finish();
}

fn bench_frodokem_decaps(c: &mut Criterion) {
    let mut group = c.benchmark_group("Decaps");
    group.sample_size(SAMPLE_SIZE);
    on_sets!(decaps, &mut group, KEYGEN_RND_LEN, ENCAPS_RND_LEN, CT_LEN, SS_LEN);
    group.finish();
}

criterion_group!(benches, bench_frodokem_keygen, bench_frodokem_encaps, bench_frodokem_decaps);
criterion_main!(benches);
