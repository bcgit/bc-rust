//! TSS1's split and recombination: a 32-byte key at 2-of-3 and 3-of-5 and a 1 KiB secret at
//! 3-of-5 over each polynomial, and a 32-byte key at 255-of-255, the costliest shape for its
//! length. A split's time includes drawing its coefficients from the DRBG.

use bouncycastle_rng::HashDRBG_SHA512;
use bouncycastle_symmetric::tss1::{Poly011B, Poly011D, TSS1, TSS1Polynomial};
use core::num::NonZeroU8;
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;

fn bench_shape<P: TSS1Polynomial>(
    group: &mut BenchmarkGroup<'_, WallTime>,
    len: usize,
    m: u8,
    n: usize,
) {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let secret = vec![0x5Au8; len];
    let threshold = NonZeroU8::new(m).unwrap();
    let mut shares = vec![vec![0u8; len + 1]; n];
    group.throughput(Throughput::Bytes(len as u64));

    let mut buffers: Vec<&mut [u8]> = shares.iter_mut().map(|s| s.as_mut_slice()).collect();
    group.bench_function(format!("split/{len}B/{m}-of-{n}"), |b| {
        b.iter(|| black_box(TSS1::<P>::split_out(&secret, threshold, &mut rng, &mut buffers)))
    });
    drop(buffers);

    let refs: Vec<&[u8]> = shares.iter().take(usize::from(m)).map(|s| s.as_slice()).collect();
    let mut out = vec![0u8; len];
    group.bench_function(format!("recombine/{len}B/{m}-of-{n}"), |b| {
        b.iter(|| black_box(TSS1::<P>::recombine_out(&refs, threshold, &mut out)))
    });
}

fn bench_tss1(c: &mut Criterion) {
    let mut group = c.benchmark_group("TSS1_011B");
    for (len, m, n) in [(32, 2, 3), (32, 3, 5), (1024, 3, 5)] {
        bench_shape::<Poly011B>(&mut group, len, m, n);
    }
    group.finish();

    let mut group = c.benchmark_group("TSS1_011D");
    for (len, m, n) in [(32, 2, 3), (32, 3, 5), (1024, 3, 5)] {
        bench_shape::<Poly011D>(&mut group, len, m, n);
    }
    group.finish();

    // About 2 million multiplications a split: ten samples.
    let mut group = c.benchmark_group("TSS1_011B");
    group.sample_size(10);
    bench_shape::<Poly011B>(&mut group, 32, 255, 255);
    group.finish();
}

criterion_group!(benches, bench_tss1);
criterion_main!(benches);
