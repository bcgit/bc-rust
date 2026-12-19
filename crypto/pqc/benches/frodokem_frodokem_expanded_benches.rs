//! FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE through the expanded keys, which read A from the
//! key, beside the keys they expand, which generate it a row at a time: key generation from a
//! seed, encapsulation with supplied randomness, decapsulation, and the expansion of a key.

use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976SHAKEParams, FrodoKEM1344SHAKEParams,
    FrodoKEMParams, FrodoKEMPrivateKey, FrodoKEMPrivateKeyExpanded, FrodoKEMPublicKeyExpanded,
    KeyGenRandomnessLen, SharedSecretLen,
};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

fn bench<P, const CT_LEN: usize, const SS_LEN: usize, const KG_LEN: usize, const ENC_LEN: usize>(
    c: &mut Criterion,
) where
    P: CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>,
{
    let bytes: [u8; KG_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
    let seed = KeyMaterial::<KG_LEN>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap();
    let rnd: [u8; ENC_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x77);
    let rnd = KeyMaterial::<ENC_LEN>::from_bytes_as_type(&rnd, KeyType::Seed).unwrap();
    let (pk, sk) = FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap();
    let xpk = FrodoKEMPublicKeyExpanded::<P>::from(&pk);
    let xsk = FrodoKEMPrivateKeyExpanded::<P>::from(&sk);
    let (ct, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = pk.encaps_with_randomness(&rnd).unwrap();

    let mut group = c.benchmark_group(P::ALG_NAME);
    group.bench_function("KeyGen", |b| {
        b.iter(|| black_box(FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap()))
    });
    group.bench_function("KeyGen expanded", |b| {
        b.iter(|| black_box(FrodoKEMPrivateKeyExpanded::<P>::from_seed(&seed).unwrap()))
    });
    group.bench_function("Expand public key", |b| {
        b.iter(|| black_box(FrodoKEMPublicKeyExpanded::<P>::from(&pk)))
    });
    group.bench_function("Encaps", |b| {
        b.iter(|| {
            black_box::<([u8; CT_LEN], KeyMaterial<SS_LEN>)>(
                pk.encaps_with_randomness(&rnd).unwrap(),
            )
        })
    });
    group.bench_function("Encaps expanded", |b| {
        b.iter(|| {
            black_box::<([u8; CT_LEN], KeyMaterial<SS_LEN>)>(
                xpk.encaps_with_randomness(&rnd).unwrap(),
            )
        })
    });
    group.bench_function("Decaps", |b| {
        b.iter(|| black_box(DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).unwrap()))
    });
    group.bench_function("Decaps expanded", |b| {
        b.iter(|| black_box(DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&xsk, &ct, ()).unwrap()))
    });
    group.finish();
}

macro_rules! bench_for {
    ($p:ty, $c:expr) => {
        bench::<
            $p,
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($c)
    };
}

fn bench_frodokem_expanded(c: &mut Criterion) {
    bench_for!(FrodoKEM976SHAKEParams, c);
    bench_for!(FrodoKEM1344SHAKEParams, c);
}

criterion_group!(benches, bench_frodokem_expanded);
criterion_main!(benches);
