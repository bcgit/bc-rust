//! With the `fips` feature: the first use of RSAES-OAEP runs the RSA self-test and is admitted once
//! it has passed; several threads at once, each by a different service, wait for the one run; and
//! OAEP stays usable through on-demand re-runs. Making the key runs no RSA self-test. One test in
//! its own binary, as the self-test status is process-global; the transport of a key and its
//! recovery are each the one first use of a process besides, which a second test starts.

mod rsa_module_gate_common;

use std::sync::Barrier;

use bouncycastle_core::errors::{KEMError, KeyTransportError, RNGError};
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::key_transport_key::{KeyTransportDecryptingKey, KeyTransportEncryptingKey};
use bouncycastle_core::traits::{KEMDecapsulator, KEMEncapsulator};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA384, sha256_self_test_status};
use bouncycastle_modexp::rsa::rsa_2048::{CT_LEN, RSA2048KEMPrivateKey};
use bouncycastle_modexp::rsa::{OAEPParams, self_test, self_test_status};
use bouncycastle_rng::DefaultRNG;
use rsa_module_gate_common::{E, P, Q, make_every_service, weak_rng};

fn oaep() -> OAEPParams<'static, SHA256> {
    OAEPParams::new(b"a label")
}

#[test]
fn oaep_on_first_use_and_through_re_runs() {
    let sk = RSA2048KEMPrivateKey::from_primes(&P, &Q, E).unwrap();
    let pk = sk.pub_key().unwrap();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: each service is admitted only after the one run has
    // passed, and only then looks at its arguments. SHA-1 makes no exception.
    const WEAK: RNGError = RNGError::SecurityStrengthInsufficientForAlgorithm;
    let key = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    let first_uses: [&(dyn Fn() + Sync); 7] = [
        &|| assert!(pk.create_encapsulator(oaep()).is_ok()),
        &|| assert!(sk.create_decapsulator(oaep()).is_ok()),
        &|| {
            assert_eq!(pk.encaps(&mut weak_rng(), oaep()).err(), Some(KEMError::RNGError(WEAK)));
        },
        &|| {
            assert_eq!(sk.decaps(&[0; CT_LEN], oaep()).err(), Some(KEMError::DecapsulationFailed));
        },
        &|| {
            assert_eq!(
                pk.transport(&mut weak_rng(), oaep(), &key).err(),
                Some(KeyTransportError::RNGError(WEAK))
            );
        },
        &|| {
            assert_eq!(
                sk.recover::<32>(&[0; CT_LEN], oaep()).err(),
                Some(KeyTransportError::DecryptionFailed)
            );
        },
        &|| assert!(pk.create_encapsulator(OAEPParams::<SHA1>::new(b"")).is_ok()),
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

    // Workers made before a re-run work after it, with different hashes for the label and MGF1.
    let params = OAEPParams::<SHA384, SHA256>::new(b"a label");
    let (enc, dec) =
        (pk.create_encapsulator(params).unwrap(), sk.create_decapsulator(params).unwrap());
    assert_eq!(self_test(), Ok(()));
    let (mut ct, mut ss) = ([0u8; CT_LEN], KeyMaterial::<32>::new());
    enc.encaps_out(&mut DefaultRNG::default(), &mut ct, &mut ss).unwrap();
    let mut back = KeyMaterial::<32>::new();
    dec.decaps_out(&ct, &mut back).unwrap();
    assert_eq!(back.ref_to_bytes(), ss.ref_to_bytes());

    // OAEP stays available while re-runs run on another thread (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..3 {
                assert_eq!(self_test(), Ok(()));
            }
        });
        s.spawn(|| {
            for _ in 0..3 {
                let ct = pk.transport(&mut DefaultRNG::default(), oaep(), &key).unwrap();
                assert_eq!(*sk.recover::<32>(&ct, oaep()).unwrap(), [0xA5; 32]);
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}

/// The transport of a key and its recovery each run the self-test when they are the first use,
/// with no other thread to have run it for them: each in a process of its own.
#[test]
fn key_transport_and_recovery_are_each_a_first_use() {
    for child in ["child_transport_is_the_first_use", "child_recovery_is_the_first_use"] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", child])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("1 passed"), "{stdout}");
    }
}

/// Run by [`key_transport_and_recovery_are_each_a_first_use`] in a process of its own.
#[test]
#[ignore = "must be the first use of RSA in its process; run by the test above"]
fn child_transport_is_the_first_use() {
    let pk = RSA2048KEMPrivateKey::from_primes(&P, &Q, E).unwrap().pub_key().unwrap();
    let key = KeyMaterial::<32>::from_bytes(&[0xA5; 32]).unwrap();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(
        pk.transport(&mut weak_rng(), oaep(), &key).err(),
        Some(KeyTransportError::RNGError(RNGError::SecurityStrengthInsufficientForAlgorithm))
    );
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
}

/// Run by [`key_transport_and_recovery_are_each_a_first_use`] in a process of its own.
#[test]
#[ignore = "must be the first use of RSA in its process; run by the test above"]
fn child_recovery_is_the_first_use() {
    let sk = RSA2048KEMPrivateKey::from_primes(&P, &Q, E).unwrap();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(
        sk.recover::<32>(&[0; CT_LEN], oaep()).err(),
        Some(KeyTransportError::DecryptionFailed)
    );
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
}
