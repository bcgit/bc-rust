//! With the `fips` feature: the first use of RSASVE, raw or with HKDF, runs the RSA self-test and is
//! admitted once it has passed; several threads at once, each by a different service, wait for the
//! one run; and RSASVE stays usable through on-demand re-runs. Making the key runs no RSA self-test.
//! One test in its own binary, as the self-test status is process-global.

mod rsa_module_gate_common;

use std::sync::Barrier;

use bouncycastle_core::errors::{KEMError, RNGError};
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::kdf_params::{KDFParams, KeyLen, RawSharedSecret};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{KEMDecapsulator, KEMEncapsulator};
use bouncycastle_digest::hkdf::{HKDFDescription, HKDFParams};
use bouncycastle_digest::sha2::{SHA256, sha256_self_test_status};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_modexp::rsa::rsa_2048::{CT_LEN, RSA2048KEMPrivateKey};
use bouncycastle_modexp::rsa::{self_test, self_test_status};
use bouncycastle_rng::DefaultRNG;
use rsa_module_gate_common::{E, P, Q, make_every_service, weak_rng};

/// `f` under the parameters of HKDF over `H`, made here since a thread cannot be handed them.
fn with_hkdf<H: HKDFParams, R>(f: impl FnOnce(KDFParams<HKDFDescription<H>, 32>) -> R) -> R {
    f(KDFParams::new(&HKDFDescription::new(), b"info", KeyLen))
}

#[test]
fn rsasve_on_first_use_and_through_re_runs() {
    let sk = RSA2048KEMPrivateKey::from_primes(&P, &Q, E).unwrap();
    let pk = sk.pub_key().unwrap();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: each service is admitted only after the one run has
    // passed, and only then looks at its arguments. A hash that is not approved makes no exception.
    const WEAK: KEMError = KEMError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm);
    const ZEROS: [u8; CT_LEN] = [0; CT_LEN];
    let first_uses: [&(dyn Fn() + Sync); 9] = [
        &|| assert!(pk.create_encapsulator(RawSharedSecret).is_ok()),
        &|| assert!(sk.create_decapsulator(RawSharedSecret).is_ok()),
        &|| with_hkdf::<SHA256, _>(|params| assert!(pk.create_encapsulator(params).is_ok())),
        &|| with_hkdf::<SHA256, _>(|params| assert!(sk.create_decapsulator(params).is_ok())),
        &|| assert_eq!(pk.encaps(&mut weak_rng(), RawSharedSecret).err(), Some(WEAK)),
        &|| {
            let refused = with_hkdf::<SHA256, _>(|params| pk.encaps(&mut weak_rng(), params).err());
            assert_eq!(refused, Some(WEAK));
        },
        &|| {
            let refused = sk.decaps(&ZEROS, RawSharedSecret).err();
            assert_eq!(refused, Some(KEMError::DecapsulationFailed));
        },
        &|| {
            let refused = with_hkdf::<SHA256, _>(|params| sk.decaps(&ZEROS, params).err());
            assert_eq!(refused, Some(KEMError::DecapsulationFailed));
        },
        &|| with_hkdf::<SM3, _>(|params| assert!(pk.create_encapsulator(params).is_ok())),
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
    let _made = make_every_service();

    // Workers made before a re-run work after it.
    let enc = pk.create_encapsulator(RawSharedSecret).unwrap();
    let dec = sk.create_decapsulator(RawSharedSecret).unwrap();
    assert_eq!(self_test(), Ok(()));
    let (mut ct, mut ss) = ([0u8; CT_LEN], KeyMaterial::<CT_LEN>::new());
    enc.encaps_out(&mut DefaultRNG::default(), &mut ct, &mut ss).unwrap();
    let mut back = KeyMaterial::<CT_LEN>::new();
    dec.decaps_out(&ct, &mut back).unwrap();
    assert_eq!(back.ref_to_bytes(), ss.ref_to_bytes());

    // RSASVE stays available while re-runs run on another thread (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..3 {
                assert_eq!(self_test(), Ok(()));
            }
        });
        s.spawn(|| {
            for _ in 0..3 {
                with_hkdf::<SHA256, _>(|params| {
                    let (ct, ss) = pk.encaps(&mut DefaultRNG::default(), params).unwrap();
                    assert_eq!(sk.decaps(&ct, params).unwrap().ref_to_bytes(), ss.ref_to_bytes());
                });
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
