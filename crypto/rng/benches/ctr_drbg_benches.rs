use bouncycastle_core::key_material::{KeyMaterial0, KeyMaterial512, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_core_test_framework::DUMMY_SEED;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{
    CTRDRBG_AES128, CTRDRBG_AES192, CTRDRBG_AES256, CTRDRBG_AES256_NoDF, SP800_90A_DRBG,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;

fn bench_ctr_drbg_aes128(c: &mut Criterion) {
    let mut rng = CTRDRBG_AES128::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[..32], KeyType::Seed).unwrap();
    rng.instantiate(false, seed, &KeyMaterial0::new(), &[], SecurityStrength::_128bit).unwrap();
    do_bench(c, &mut rng, "rng::ctr_drbg80090a::CTRDRBG_AES128");
}

fn bench_ctr_drbg_aes192(c: &mut Criterion) {
    let mut rng = CTRDRBG_AES192::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[..48], KeyType::Seed).unwrap();
    rng.instantiate(false, seed, &KeyMaterial0::new(), &[], SecurityStrength::_192bit).unwrap();
    do_bench(c, &mut rng, "rng::ctr_drbg80090a::CTRDRBG_AES192");
}

fn bench_ctr_drbg_aes256(c: &mut Criterion) {
    let mut rng = CTRDRBG_AES256::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[..64], KeyType::Seed).unwrap();
    rng.instantiate(false, seed, &KeyMaterial0::new(), &[], SecurityStrength::_256bit).unwrap();
    do_bench(c, &mut rng, "rng::ctr_drbg80090a::CTRDRBG_AES256");
}

fn bench_ctr_drbg_aes256_no_df(c: &mut Criterion) {
    let mut rng = CTRDRBG_AES256_NoDF::new_uninitialized();
    let seed = KeyMaterial512::from_bytes_as_type(&DUMMY_SEED[..48], KeyType::Seed).unwrap();
    rng.instantiate(false, seed, &KeyMaterial0::new(), &[], SecurityStrength::_256bit).unwrap();
    do_bench(c, &mut rng, "rng::ctr_drbg80090a::CTRDRBG_AES256_NoDF");
}

fn do_bench(c: &mut Criterion, rng: &mut impl RNG, test_group_name: &str) {
    let mut data_block = [0_u8; 1024];
    let mut big_data = Vec::new();
    let iters = 16;
    for _ in 0..iters {
        big_data.extend_from_slice(&data_block);
    }

    let mut group = c.benchmark_group(test_group_name);
    group.throughput(Throughput::Bytes(big_data.len() as u64));
    group.bench_function(
        format!("Single invocation of {} output bytes", big_data.len() as u64),
        |b| {
            b.iter(|| {
                rng.next_bytes_out(black_box(&mut big_data[..])).unwrap();
                black_box(&big_data[..]);
            })
        },
    );
    group.finish();

    let mut group = c.benchmark_group(test_group_name);
    group.throughput(Throughput::Bytes(big_data.len() as u64));
    group.bench_function(
        format!("{} invocations of {} output bytes", iters, data_block.len() as u64),
        |b| {
            b.iter(|| {
                for _ in 0..iters {
                    rng.next_bytes_out(black_box(&mut data_block)).unwrap();
                    black_box(&data_block);
                }
            })
        },
    );
    group.finish();
}

criterion_group!(
    benches,
    bench_ctr_drbg_aes128,
    bench_ctr_drbg_aes192,
    bench_ctr_drbg_aes256,
    bench_ctr_drbg_aes256_no_df
);
criterion_main!(benches);
