use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::argon2::{Argon2Params, Argon2id};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::num::NonZeroUsize;

fn bench_argon2id(c: &mut Criterion) {
    let password =
        KeyMaterial::<64>::from_bytes_as_type(b"correct horse battery staple", KeyType::Unknown)
            .unwrap();
    let salt = [0x5Au8; 16];

    let mut group = c.benchmark_group("Argon2id");
    group.sample_size(10);
    // (m, t, p, threads): RFC 9106 Section 4's second recommended option on 1, 2 and 4 threads,
    // and a small memory on one lane.
    for (m, t, p, threads) in
        [(1 << 16, 3, 4, 1), (1 << 16, 3, 4, 2), (1 << 16, 3, 4, 4), (1 << 10, 3, 1, 1)]
    {
        let params = Argon2Params::new(m, t, p).unwrap();
        let argon2 = Argon2id::new(params).with_max_threads(NonZeroUsize::new(threads).unwrap());
        // The caller's working memory, allocated once: the function itself, not the allocator.
        let mut work = vec![0u8; params.work_len()];
        group.bench_function(format!("m = {m} KiB, t = {t}, p = {p}, {threads} threads"), |b| {
            let mut out = KeyMaterial::<32>::new();
            b.iter(|| {
                argon2
                    .derive_key_with_memory_out(
                        black_box(&password),
                        &salt,
                        32,
                        &mut work,
                        &mut out,
                    )
                    .unwrap()
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_argon2id);
criterion_main!(benches);
