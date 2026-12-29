//! With the `fips` feature: the first RSA signature made or verified runs the SHA-256 and RSA
//! self-tests, and is admitted once they have passed; several threads at once, by different
//! services, all wait for the one run; on-demand re-runs pass again while RSA stays usable. What
//! is not a signature does not run it. One test in its own binary, as the self-test status is
//! process-global.

mod rsa_module_gate_common;

use std::sync::Barrier;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::kdf_params::RawSharedSecret;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey,
};
use bouncycastle_core::traits::{HashOneShot, PrivateKey, SignatureSigner};
use bouncycastle_digest::sha2::{SHA256, sha256_self_test_status};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_modexp::rsa::rsa_2048::{
    RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256, RSA2048KEMPrivateKey, SIG_LEN,
};
use bouncycastle_modexp::rsa::{
    RSA2048, RSAPrivateKey, RSASSA_PKCS1_v1_5, RSASignatureAlgorithm, self_test, self_test_status,
    sign_from_hash_deterministic, verify_from_hash,
};
use bouncycastle_rng::DefaultRNG;
use rsa_module_gate_common::{E, P, Q, make_every_service};

type Pkcs1 = RSA2048_PKCS1_v1_5_SHA256;
type Pss = RSA2048_PSS_SHA256;

#[test]
fn rsa_signatures_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // The making, encoding and decoding of the keys, and key establishment, run no RSA self-test.
    let sk = RSAPrivateKey::<Pkcs1>::from_primes(&P, &Q, E).unwrap();
    assert!(RSAPrivateKey::<Pkcs1>::from_bytes(&PrivateKey::encode(&sk)).unwrap() == sk);
    let pk = sk.pub_key().unwrap();
    let pss_pk = pk.components().key::<Pss>();
    let kem = RSA2048KEMPrivateKey::from_primes(&P, &Q, E).unwrap();
    let (ct, ss) =
        kem.pub_key().unwrap().encaps(&mut DefaultRNG::default(), RawSharedSecret).unwrap();
    assert_eq!(kem.decaps(&ct, RawSharedSecret).unwrap().ref_to_bytes(), ss.ref_to_bytes());
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT bypasses the gate,
    // so the run does not wait on itself), the others wait for it, and each service is admitted
    // only after it has passed. A hash with no self-test makes no exception.
    let first_uses: [&(dyn Fn() + Sync); 6] = [
        &|| drop(sk.create_signer_deterministic(()).unwrap()),
        &|| {
            assert_eq!(
                pk.verify(b"message", (), &[0; SIG_LEN]),
                Err(SignatureError::SignatureVerificationFailed)
            )
        },
        &|| assert!(sign_from_hash_deterministic(&sk, &[0x11; 32]).is_ok()),
        &|| {
            assert_eq!(
                verify_from_hash(&pss_pk, &[0x11; 32], &[0; SIG_LEN]),
                Err(SignatureError::SignatureVerificationFailed)
            )
        },
        &|| assert!(!Pss::emsa_verify::<SIG_LEN>(&[0x11; 32], &[0; SIG_LEN])),
        &|| {
            let sk = sk.components().key::<RSASSA_PKCS1_v1_5<RSA2048, SM3>>();
            sk.create_signer_deterministic(()).map(drop).unwrap()
        },
    ];
    let start = Barrier::new(first_uses.len());
    std::thread::scope(|s| {
        for first_use in first_uses {
            s.spawn(|| {
                start.wait();
                first_use();
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    // Every service.
    let _made = make_every_service();

    // A signer made before an on-demand re-run still signs after it.
    let mut held = sk.create_signer_deterministic(()).unwrap();
    held.do_update(b"before");
    assert_eq!(self_test(), Ok(()));
    held.do_update(b" and after");
    let sig: [u8; SIG_LEN] = held.do_final().unwrap();
    assert_eq!(pk.verify(b"before and after", (), &sig), Ok(()));
    assert_eq!(verify_from_hash(&pk, &SHA256::hash(b"before and after"), &sig), Ok(()));

    // RSA stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..3 {
                assert_eq!(self_test(), Ok(()));
            }
        });
        s.spawn(|| {
            for _ in 0..3 {
                let sig: [u8; SIG_LEN] = sk.sign_deterministic(b"during", ()).unwrap();
                assert_eq!(pk.verify(b"during", (), &sig), Ok(()));
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
