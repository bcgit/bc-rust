//! LMS and HSS verification. The library makes no LMS signature and a bench reads no vector
//! file, so what is verified is a signature of the right shape and no meaning: verification
//! does every hash it does for a good one, with the same expected number of chain steps (Q is
//! a hash of the signature's C and the message either way), and fails at the comparison with
//! T[1], which each bench asserts. Under HSS the signature of the first signed public key
//! then fails, so an HSS key is benched at one level: each further level costs one more LMS
//! verification of its parameter set.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{OneShotVerifyingKey, SignatureFirstVerifyingKey};
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_pqc::lms::{HSSPublicKey, LMOTSParameters, LMSParameters, LMSPublicKey};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;

const MSG: &[u8] = b"The quick brown fox jumped over the lazy dog";

/// An LMS public key of the two parameter sets, and a signature of its length with their
/// typecodes: leaf 5, and bytes that count up for I, T[1], C, y and the path.
fn key_and_signature(lms_type: u32, lmots_type: u32) -> (LMSPublicKey, Vec<u8>) {
    let lms = LMSParameters::from_typecode(lms_type).unwrap();
    let lmots = LMOTSParameters::from_typecode(lmots_type).unwrap();
    let mut pk = [lms_type.to_be_bytes(), lmots_type.to_be_bytes()].concat();
    pk.extend((0..16 + lms.m()).map(|i| i as u8));
    let pk = LMSPublicKey::from_bytes(&pk).unwrap();

    let mut sig: Vec<u8> = (0..pk.sig_len()).map(|i| (i * 7) as u8).collect();
    sig[..4].copy_from_slice(&5u32.to_be_bytes());
    sig[4..8].copy_from_slice(&lmots_type.to_be_bytes());
    let lms_type_at = 4 + lmots.sig_len();
    sig[lms_type_at..lms_type_at + 4].copy_from_slice(&lms_type.to_be_bytes());
    (pk, sig)
}

const FAILED: Result<(), SignatureError> = Err(SignatureError::SignatureVerificationFailed);

/// One tree of height 5 over each hash function and each Winternitz width, which decides the
/// cost, and the tallest tree over the cheapest width.
fn lms_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("LMS/Verify");
    group.throughput(Throughput::Elements(1));
    let sets = (0..4)
        .flat_map(|hash| (0..4).map(move |w| (5 + 5 * hash, 1 + 4 * hash + w)))
        .chain([(9, 4), (24, 16)]);
    for (lms_type, lmots_type) in sets {
        let (pk, sig) = key_and_signature(lms_type, lmots_type);
        let name = format!("{}/{}", pk.lms_parameters().name(), pk.lmots_parameters().name());
        group.bench_function(name, |b| {
            b.iter(|| assert_eq!(black_box(&pk).verify(MSG, (), black_box(&sig)), FAILED))
        });
    }
    group.finish();
}

/// The same through an HSS key of one level, and through its streaming verifier.
fn hss_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("HSS/Verify");
    group.throughput(Throughput::Elements(1));
    for (lms_type, lmots_type) in [(5, 4), (10, 8), (15, 12), (20, 16)] {
        let (lms_pk, lms_sig) = key_and_signature(lms_type, lmots_type);
        let (mut pk, mut len) = ([0u8; 60], 4);
        pk[..4].copy_from_slice(&1u32.to_be_bytes());
        let mut encoded = [0u8; 56];
        let lms_len = lms_pk.encode_out(&mut encoded);
        pk[4..4 + lms_len].copy_from_slice(&encoded[..lms_len]);
        len += lms_len;
        let pk = HSSPublicKey::from_bytes(&pk[..len]).unwrap();
        let sig = [&0u32.to_be_bytes()[..], &lms_sig].concat();

        let name =
            format!("{}/{}", lms_pk.lms_parameters().name(), lms_pk.lmots_parameters().name());
        group.bench_function(format!("{name}/L=1"), |b| {
            b.iter(|| assert_eq!(black_box(&pk).verify(MSG, (), black_box(&sig)), FAILED))
        });
        group.bench_function(format!("{name}/L=1/streaming"), |b| {
            b.iter(|| {
                let mut verifier = black_box(&pk).create_verifier_for(black_box(&sig), ()).unwrap();
                verifier.do_update(MSG);
                assert_eq!(verifier.do_verify_final(), FAILED)
            })
        });
    }
    group.finish();
}

criterion_group!(benches, lms_verify, hss_verify);
criterion_main!(benches);
