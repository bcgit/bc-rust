//! With the `fips` feature: signing and verifying outside the module never run the ECDSA
//! self-test; the first use of ECDSA in the module, key generation and the public key under a
//! hash outside it included, runs the SHA-256, HMAC and ECDSA self-tests, and is admitted once
//! they have passed; several threads using it first at once all wait for the one run; on-demand
//! re-runs pass again while ECDSA stays usable. One test in its own binary, as the self-test
//! status is process-global.

#[path = "ecdsa_fips_common/mod.rs"]
mod ecdsa_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotVerifyingKey, SigningKey,
};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, SignatureSigner};
use bouncycastle_digest::ripemd::RIPEMD160;
use bouncycastle_digest::sha2::{SHA256, sha256_self_test_status};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, self_test, self_test_status};
use ecdsa_fips_common::{
    assert_every_service_admitted, assert_outside_the_module_admitted, assert_private_keys_encode,
    assert_sha1_signs_and_verifies, assert_the_public_keys_belong_to_the_private_keys, p256_pk,
    p256_sk, rng, sha1_services,
};
use std::sync::Barrier;

#[test]
fn ecdsa_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // Outside the module, nothing runs the self-test; nor does encoding a decoded private key,
    // which is not gated.
    assert_outside_the_module_admitted();
    assert_private_keys_encode();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(bouncycastle_digest::hmac::self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT's workers bypass
    // the gate, so the run does not wait on itself), the others wait for it, and every pair is
    // made only after it has passed, SHA-256's and HMAC's having run first. A pair generated
    // over SM3 and the public key of a key over RIPEMD-160 are first uses like any other: neither
    // uses the hash, and `with_hash` would re-pair what they return with SHA-256.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                start.wait();
                assert!(ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng()).is_ok());
                assert_eq!(self_test_status(), SelfTestStatus::Passed);
            });
        }
        s.spawn(|| {
            start.wait();
            assert!(ECDSAPrivateKey::<P256, SM3>::generate(&mut rng()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            let sk = ECDSAPrivateKey::<P256, RIPEMD160>::from_bytes(&[0x11; 32]).unwrap();
            assert_eq!(sk.pub_key().map(|pk| pk.with_hash()), Ok(p256_pk()));
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
    });
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(bouncycastle_digest::hmac::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    assert_every_service_admitted();
    // ECDSA with SHA-1 is in the same gate, and its first use runs the SHA-1 self-test.
    assert_eq!(sha1_services(), [Ok(()), Ok(())]);
    assert_sha1_signs_and_verifies();
    assert_eq!(bouncycastle_digest::sha1::self_test_status(), SelfTestStatus::Passed);
    // The public keys the checks decode are the ones the gated derivation gives.
    assert_the_public_keys_belong_to_the_private_keys();

    // A signer made before an on-demand re-run still signs after it.
    let sk = p256_sk();
    let mut held = SigningKey::<_, 64>::create_signer(&sk, (), &mut rng()).unwrap();
    held.do_update(b"before");
    assert_eq!(self_test(), Ok(()));
    held.do_update(b" and after");
    let sig = held.do_final().unwrap();
    assert_eq!(p256_pk().verify(b"before and after", (), &sig), Ok(()));

    // ECDSA stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..5 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..5 {
                let sig = p256_sk().sign_deterministic(b"during", ()).unwrap();
                assert_eq!(p256_pk().verify(b"during", (), &sig), Ok(()));
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
