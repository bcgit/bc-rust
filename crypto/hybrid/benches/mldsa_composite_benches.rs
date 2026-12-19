//! Criterion benches for the 18 Composite ML-DSA algorithms of RFC 10073: key generation,
//! signing and verification, each under its own algorithm name. Signing over a digest the
//! caller made (`sign_ph_out`), streaming and the CMS functions run the same combiner and are
//! not benched apart. An RSA composite's key generation is mostly RSA's, whose candidate search
//! takes a time that varies from key to key; those run at criterion's smallest sample size.

use bouncycastle_core::signature_key::{OneShotVerifyingKey, VariableLengthOneShotSigningKey};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_rng::HashDRBG_SHA512;
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

const MSG: &[u8] = b"a representative message for benchmarking Composite ML-DSA";

fn keygen<A: CompositeMLDSA>(group: &mut BenchmarkGroup<'_, WallTime>) {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let mut sk = CompositeMLDSAPrivateKey::<A>::zeroized();
    group.bench_function(A::ALG_NAME, |b| {
        b.iter(|| CompositeMLDSAPrivateKey::generate_out(&mut rng, black_box(&mut sk)).unwrap())
    });
}

fn sign<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    group: &mut BenchmarkGroup<'_, WallTime>,
) {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (_, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng).unwrap();
    let mut sig = [0u8; SIG_LEN];
    group.bench_function(A::ALG_NAME, |b| {
        b.iter(|| {
            sk.sign_variable_length_out(black_box(MSG), b"", &mut rng, black_box(&mut sig)).unwrap()
        })
    });
}

fn verify<A: CompositeMaxSignatureLen<SIG_LEN>, const SIG_LEN: usize>(
    group: &mut BenchmarkGroup<'_, WallTime>,
) {
    let mut rng = HashDRBG_SHA512::new_from_os();
    let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng).unwrap();
    let mut sig = [0u8; SIG_LEN];
    let len = sk.sign_variable_length_out(MSG, b"", &mut rng, &mut sig).unwrap();
    group.bench_function(A::ALG_NAME, |b| {
        b.iter(|| pk.verify(black_box(MSG), b"", black_box(&sig[..len])).unwrap())
    });
}

fn bench_keygen(c: &mut Criterion) {
    let mut group = c.benchmark_group("Composite ML-DSA KeyGen");
    keygen::<MLDSA44_Ed25519_SHA512>(&mut group);
    keygen::<MLDSA44_ECDSA_P256_SHA256>(&mut group);
    keygen::<MLDSA65_ECDSA_P256_SHA512>(&mut group);
    keygen::<MLDSA65_ECDSA_P384_SHA512>(&mut group);
    keygen::<MLDSA65_ECDSA_brainpoolP256r1_SHA512>(&mut group);
    keygen::<MLDSA65_Ed25519_SHA512>(&mut group);
    keygen::<MLDSA87_ECDSA_P384_SHA512>(&mut group);
    keygen::<MLDSA87_ECDSA_brainpoolP384r1_SHA512>(&mut group);
    keygen::<MLDSA87_Ed448_SHAKE256>(&mut group);
    keygen::<MLDSA87_ECDSA_P521_SHA512>(&mut group);
    group.finish();

    let mut group = c.benchmark_group("Composite ML-DSA KeyGen (RSA)");
    group.sample_size(10);
    keygen::<MLDSA44_RSA2048_PSS_SHA256>(&mut group);
    keygen::<MLDSA44_RSA2048_PKCS15_SHA256>(&mut group);
    keygen::<MLDSA65_RSA3072_PSS_SHA512>(&mut group);
    keygen::<MLDSA65_RSA3072_PKCS15_SHA512>(&mut group);
    keygen::<MLDSA65_RSA4096_PSS_SHA512>(&mut group);
    keygen::<MLDSA65_RSA4096_PKCS15_SHA512>(&mut group);
    keygen::<MLDSA87_RSA3072_PSS_SHA512>(&mut group);
    keygen::<MLDSA87_RSA4096_PSS_SHA512>(&mut group);
    group.finish();
}

fn bench_sign(c: &mut Criterion) {
    let mut group = c.benchmark_group("Composite ML-DSA Sign");
    sign::<MLDSA44_RSA2048_PSS_SHA256, { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA44_RSA2048_PKCS15_SHA256, { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN }>(
        &mut group,
    );
    sign::<MLDSA44_Ed25519_SHA512, { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA44_ECDSA_P256_SHA256, { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA65_RSA3072_PSS_SHA512, { MLDSA65_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA65_RSA3072_PKCS15_SHA512, { MLDSA65_RSA3072_PKCS15_SHA512::SIG_MAX_LEN }>(
        &mut group,
    );
    sign::<MLDSA65_RSA4096_PSS_SHA512, { MLDSA65_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA65_RSA4096_PKCS15_SHA512, { MLDSA65_RSA4096_PKCS15_SHA512::SIG_MAX_LEN }>(
        &mut group,
    );
    sign::<MLDSA65_ECDSA_P256_SHA512, { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA65_ECDSA_P384_SHA512, { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
    >(&mut group);
    sign::<MLDSA65_Ed25519_SHA512, { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA87_ECDSA_P384_SHA512, { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
    >(&mut group);
    sign::<MLDSA87_Ed448_SHAKE256, { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA87_RSA3072_PSS_SHA512, { MLDSA87_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA87_RSA4096_PSS_SHA512, { MLDSA87_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    sign::<MLDSA87_ECDSA_P521_SHA512, { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN }>(&mut group);
    group.finish();
}

fn bench_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("Composite ML-DSA Verify");
    verify::<MLDSA44_RSA2048_PSS_SHA256, { MLDSA44_RSA2048_PSS_SHA256::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA44_RSA2048_PKCS15_SHA256, { MLDSA44_RSA2048_PKCS15_SHA256::SIG_MAX_LEN }>(
        &mut group,
    );
    verify::<MLDSA44_Ed25519_SHA512, { MLDSA44_Ed25519_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA44_ECDSA_P256_SHA256, { MLDSA44_ECDSA_P256_SHA256::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA65_RSA3072_PSS_SHA512, { MLDSA65_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA65_RSA3072_PKCS15_SHA512, { MLDSA65_RSA3072_PKCS15_SHA512::SIG_MAX_LEN }>(
        &mut group,
    );
    verify::<MLDSA65_RSA4096_PSS_SHA512, { MLDSA65_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA65_RSA4096_PKCS15_SHA512, { MLDSA65_RSA4096_PKCS15_SHA512::SIG_MAX_LEN }>(
        &mut group,
    );
    verify::<MLDSA65_ECDSA_P256_SHA512, { MLDSA65_ECDSA_P256_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA65_ECDSA_P384_SHA512, { MLDSA65_ECDSA_P384_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SIG_MAX_LEN },
    >(&mut group);
    verify::<MLDSA65_Ed25519_SHA512, { MLDSA65_Ed25519_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA87_ECDSA_P384_SHA512, { MLDSA87_ECDSA_P384_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SIG_MAX_LEN },
    >(&mut group);
    verify::<MLDSA87_Ed448_SHAKE256, { MLDSA87_Ed448_SHAKE256::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA87_RSA3072_PSS_SHA512, { MLDSA87_RSA3072_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA87_RSA4096_PSS_SHA512, { MLDSA87_RSA4096_PSS_SHA512::SIG_MAX_LEN }>(&mut group);
    verify::<MLDSA87_ECDSA_P521_SHA512, { MLDSA87_ECDSA_P521_SHA512::SIG_MAX_LEN }>(&mut group);
    group.finish();
}

criterion_group!(benches, bench_keygen, bench_sign, bench_verify);
criterion_main!(benches);
