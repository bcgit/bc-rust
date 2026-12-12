use bouncycastle_core::agreement_key::AgreementKey;
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_ec::curve::Curve;
use bouncycastle_ec::dhkem::DHKEMCurve;
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, CurveSM2, P256, P384, P521, Secp256K1};
use bouncycastle_rng::DefaultRNG;
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

fn bench_curve<C, const SS_LEN: usize>(c: &mut Criterion, group: &str)
where
    C: Curve<FeBytes = [u8; SS_LEN]>,
{
    let (_pk_a, sk_a) = ECCDHPrivateKey::<C>::generate(&mut DefaultRNG::default()).unwrap();
    let (pk_b, _sk_b) = ECCDHPrivateKey::<C>::generate(&mut DefaultRNG::default()).unwrap();

    let mut group = c.benchmark_group(group);
    group.bench_function("keygen", |bencher| {
        bencher
            .iter(|| black_box(ECCDHPrivateKey::<C>::generate(&mut DefaultRNG::default()).unwrap()))
    });
    // The one-shot and the worker share the core, so one `agree` bench covers both.
    group.bench_function("agree", |bencher| {
        bencher
            .iter(|| black_box(black_box(&sk_a).agree(black_box(&pk_b), RawSharedSecret).unwrap()))
    });
    group.finish();
}

/// DHKEM (RFC 9180 Section 4.1) on one curve. `encaps` includes the ephemeral keygen and its RNG.
fn bench_dhkem_curve<C, const N_ENC: usize, const N_SECRET: usize>(c: &mut Criterion, group: &str)
where
    C: DHKEMCurve<SharedSecret = KeyMaterial<N_SECRET>> + Curve<PkUncompressed = [u8; N_ENC]>,
{
    let (pk, sk) = ECCDHPrivateKey::<C>::generate(&mut DefaultRNG::default()).unwrap();
    let (ct, _ss) = pk.encaps(&mut DefaultRNG::default(), ()).unwrap();

    let mut group = c.benchmark_group(group);
    group.bench_function("encaps", |bencher| {
        bencher.iter(|| black_box(black_box(&pk).encaps(&mut DefaultRNG::default(), ()).unwrap()))
    });
    group.bench_function("decaps", |bencher| {
        bencher.iter(|| black_box(black_box(&sk).decaps(black_box(&ct), ()).unwrap()))
    });
    group.finish();
}

fn bench_eccdh(c: &mut Criterion) {
    bench_curve::<P256, 32>(c, "eccdh_p256");
    bench_curve::<P384, 48>(c, "eccdh_p384");
    bench_curve::<P521, 66>(c, "eccdh_p521");
    bench_curve::<Secp256K1, 32>(c, "eccdh_secp256k1");
    bench_curve::<Bp256r1, 32>(c, "eccdh_bp256r1");
    bench_curve::<Bp384r1, 48>(c, "eccdh_bp384r1");
    bench_curve::<Bp512r1, 64>(c, "eccdh_bp512r1");
    bench_curve::<CurveSM2, 32>(c, "eccdh_curvesm2");
}

fn bench_dhkem(c: &mut Criterion) {
    bench_dhkem_curve::<P256, 65, 32>(c, "dhkem_p256");
    bench_dhkem_curve::<P384, 97, 48>(c, "dhkem_p384");
    bench_dhkem_curve::<P521, 133, 64>(c, "dhkem_p521");
}

criterion_group!(benches, bench_eccdh, bench_dhkem);
criterion_main!(benches);
