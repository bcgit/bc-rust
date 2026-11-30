use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey, VerifyingKey,
};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_core::traits::{PrivateKey, PublicKey, SignatureSigner, SignatureVerifier};
use bouncycastle_ec::ed::ed448::{Ed448PrivateKey, Ed448PublicKey};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;

/// A short message, where the curve arithmetic is the whole cost, and a longer one, where
/// Ed448's two passes over the message and Ed448ph's one begin to show.
const MSG_LENS: [usize; 2] = [64, 16 * 1024];

/// The 57 octets a key generation draws, from an RNG that only copies them out, so that no
/// DRBG is measured.
const SEED: [u8; 57] = [0x2A; 57];

fn bench_ed448_keys(c: &mut Criterion) {
    let (pk, sk) = Ed448PrivateKey::generate(&mut FixedSeedRNG::new(SEED)).unwrap();
    let sk_bytes = sk.encode();
    let pk_bytes = pk.encode();

    let mut group = c.benchmark_group("ed448_keys");
    group.bench_function("keygen", |b| {
        b.iter(|| {
            black_box(Ed448PrivateKey::generate(&mut FixedSeedRNG::new(black_box(SEED))).unwrap())
        })
    });
    // Key expansion: SHAKE256 and a fixed-base multiplication.
    group.bench_function("sk_from_bytes", |b| {
        b.iter(|| black_box(Ed448PrivateKey::from_bytes(black_box(&sk_bytes)).unwrap()))
    });
    // Full validation: decompression and the subgroup check.
    group.bench_function("pk_from_bytes", |b| {
        b.iter(|| black_box(Ed448PublicKey::from_bytes(black_box(&pk_bytes)).unwrap()))
    });
    group.bench_function("pk_from_sk", |b| b.iter(|| black_box(black_box(&sk).pub_key().unwrap())));
    group.finish();
}

/// Ed448 through the one-shots, its only form.
fn bench_ed448(c: &mut Criterion) {
    let (pk, sk) = Ed448PrivateKey::generate(&mut FixedSeedRNG::new(SEED)).unwrap();

    let mut group = c.benchmark_group("ed448");
    for len in MSG_LENS {
        let msg = vec![0xA5u8; len];
        let sig = sk.sign_deterministic(&msg, b"").unwrap();

        group.throughput(Throughput::Bytes(len as u64));
        group.bench_with_input(BenchmarkId::new("sign", len), &msg, |b, msg| {
            b.iter(|| black_box(black_box(&sk).sign_deterministic(black_box(msg), b"").unwrap()))
        });
        group.bench_with_input(BenchmarkId::new("verify", len), &msg, |b, msg| {
            b.iter(|| black_box(&pk).verify(black_box(msg), b"", black_box(&sig)).unwrap())
        });
    }
    group.finish();
}

/// Ed448ph through the workers; its one-shots run the same workers.
fn bench_ed448ph(c: &mut Criterion) {
    let (pk, sk) = Ed448PrivateKey::generate(&mut FixedSeedRNG::new(SEED)).unwrap();

    let mut group = c.benchmark_group("ed448ph");
    for len in MSG_LENS {
        let msg = vec![0xA5u8; len];
        let mut signer = sk.as_prehash().create_signer_deterministic(b"").unwrap();
        signer.do_update(&msg);
        let sig = signer.do_final().unwrap();

        group.throughput(Throughput::Bytes(len as u64));
        group.bench_with_input(BenchmarkId::new("sign", len), &msg, |b, msg| {
            b.iter(|| {
                let mut signer =
                    black_box(&sk).as_prehash().create_signer_deterministic(b"").unwrap();
                signer.do_update(black_box(msg));
                black_box(signer.do_final().unwrap())
            })
        });
        group.bench_with_input(BenchmarkId::new("verify", len), &msg, |b, msg| {
            b.iter(|| {
                let mut verifier = black_box(&pk).as_prehash().create_verifier(b"").unwrap();
                verifier.do_update(black_box(msg));
                verifier.do_verify_final(black_box(&sig)).unwrap()
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_ed448_keys, bench_ed448, bench_ed448ph);
criterion_main!(benches);
