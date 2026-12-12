use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey,
};
use bouncycastle_core::traits::CollisionResistantHash;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_ec::ecdsa::ECDSACurve;
use bouncycastle_ec::ecdsa::ECDSAHash;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_rng::DefaultRNG;
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

const MSG: &[u8] = b"a representative message for benchmarking ECDSA";

/// Key generation, the random and the deterministic signer, and verification for one curve
/// and hash. The one-shots and the workers share the core, so one bench of each covers both.
fn bench_curve<C, H, const SIG_LEN: usize>(c: &mut Criterion, group: &str)
where
    C: ECDSACurve<Signature = [u8; SIG_LEN]>,
    H: ECDSAHash + CollisionResistantHash,
{
    let (pk, sk) = ECDSAPrivateKey::<C, H>::generate(&mut DefaultRNG::default()).unwrap();
    let sig = sk.sign(MSG, (), &mut DefaultRNG::default()).unwrap();

    let mut group = c.benchmark_group(group);
    group.bench_function("keygen", |bencher| {
        bencher.iter(|| {
            black_box(ECDSAPrivateKey::<C, H>::generate(&mut DefaultRNG::default()).unwrap())
        })
    });
    group.bench_function("sign", |bencher| {
        bencher.iter(|| {
            black_box(black_box(&sk).sign(black_box(MSG), (), &mut DefaultRNG::default()).unwrap())
        })
    });
    group.bench_function("sign_deterministic", |bencher| {
        bencher.iter(|| black_box(black_box(&sk).sign_deterministic(black_box(MSG), ()).unwrap()))
    });
    group.bench_function("verify", |bencher| {
        bencher.iter(|| black_box(&pk).verify(black_box(MSG), (), black_box(&sig)).unwrap())
    });
    group.finish();
}

fn bench_ecdsa(c: &mut Criterion) {
    bench_curve::<P256, SHA256, 64>(c, "ecdsa_p256_sha256");
    bench_curve::<P384, SHA384, 96>(c, "ecdsa_p384_sha384");
    bench_curve::<P521, SHA512, 132>(c, "ecdsa_p521_sha512");
    bench_curve::<Secp256K1, SHA256, 64>(c, "ecdsa_secp256k1_sha256");
    bench_curve::<Bp256r1, SHA256, 64>(c, "ecdsa_bp256r1_sha256");
    bench_curve::<Bp384r1, SHA384, 96>(c, "ecdsa_bp384r1_sha384");
    bench_curve::<Bp512r1, SHA512, 128>(c, "ecdsa_bp512r1_sha512");
}

criterion_group!(benches, bench_ecdsa);
criterion_main!(benches);
