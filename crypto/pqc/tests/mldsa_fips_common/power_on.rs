//! The power-on scenario of `mldsa_fips_power_on_tests` and
//! `mldsa_lowmemory_fips_power_on_tests`, over the binary's `form`.

use crate::form::{
    Alg, MLDSATrait, PK_LEN, Pk, SIG_LEN, SK_LEN, Sk, Sk65, self_test, self_test_status,
};
use crate::mldsa_fips_common::{
    Sig, assert_every_service_admitted, assert_ungated_services_run, keys,
    keys_made_without_a_gate, rng, seed, workers,
};
use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::signature_key::{DeterministicOneShotSigningKey, OneShotVerifyingKey};
use bouncycastle_core::traits::{
    KeyPairFromSeed, PrivateKey, PublicKey, SignatureSigner, SignatureVerifier,
};
use bouncycastle_digest::sha3;
use std::sync::Barrier;

#[test]
fn mldsa_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // What computes nothing runs nothing: the all-zero keys and their copies, comparisons and
    // views, a public key's encoding, and what the keys print.
    assert_ungated_services_run(&keys_made_without_a_gate());
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha3::self_test_status(), SelfTestStatus::NotRun);
    // Decoding a public key takes its hash, which runs the SHA-3 self-test and not ML-DSA's.
    let decoded = Pk::from_bytes(&[0x11u8; PK_LEN]).unwrap();
    assert!(!format!("{decoded:?}").contains("(no key)"));
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Passed);

    // First use, from several threads at once: one runs the self-test (the KAT calls the
    // functions below the gate, so the run does not wait on itself), the others wait for it, and
    // every service is given only after it has passed, SHA-3's self-test having run first.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            assert!(Alg::keygen(&mut rng()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(Sk65::from_seed(&seed()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            // Not a key's signature: the verification runs and says so.
            let pk = Pk::from_bytes(&[0x11u8; PK_LEN]).unwrap();
            let verified =
                OneShotVerifyingKey::<Alg, SIG_LEN>::verify(&pk, b"m", b"", &[0u8; SIG_LEN]);
            assert!(verified.is_err());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            // The decoding of a private key, whatever it makes of these bytes.
            let _ = <Sk as PrivateKey<SK_LEN>>::from_bytes(&[0x11u8; SK_LEN]);
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
    });
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    assert_every_service_admitted();

    // A signer and a verifier made before an on-demand re-run still work after it.
    let keys = keys();
    let mut held = workers(&keys);
    held.signer.do_update(b"mess");
    held.verifier.do_update(b"mess");
    assert_eq!(self_test(), Ok(()));
    held.signer.do_update(b"age");
    held.verifier.do_update(b"age");
    let sig: Sig = held.signer.do_final().unwrap();
    assert_eq!(sig, keys.sig);
    assert_eq!(held.verifier.do_verify_final(&sig), Ok(()));

    // ML-DSA stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..3 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            let keys = &keys;
            for _ in 0..3 {
                let sig: Sig = keys.sk.sign_deterministic(b"during", b"").unwrap();
                assert_eq!(keys.pk.verify(b"during", b"", &sig), Ok(()));
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
