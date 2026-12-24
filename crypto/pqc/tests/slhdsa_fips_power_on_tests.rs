//! With the `fips` feature: decoding a key, its public key and its pre-hash view never run the
//! SLH-DSA self-test; the first use of SLH-DSA in the module runs the SHA-256, SHA-512, HMAC,
//! SHA-3 and SLH-DSA self-tests, and is admitted once they have passed; several threads using it
//! first at once all wait for the one run; on-demand re-runs pass again while SLH-DSA stays
//! usable. One test in its own binary, as the self-test status is process-global.

#[path = "slhdsa_fips_common/mod.rs"]
mod slhdsa_fips_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey, VerifyingKey,
};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, SignatureSigner, SignatureVerifier};
use bouncycastle_digest::sha2::{sha256_self_test_status, sha512_self_test_status};
use bouncycastle_pqc::slhdsa::hazmat::InternalSigningKey;
use bouncycastle_pqc::slhdsa::{
    SLHDSA_SHA2_128f, SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHAKE_128f, SLHDSATrait, self_test,
    self_test_status,
};
use slhdsa_fips_common::{H, SIG_LEN, assert_every_service_admitted, pk, rng, sk};
use std::sync::Barrier;

#[test]
fn slhdsa_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // What computes nothing runs nothing: decoding, the stored public key, the pre-hash views,
    // and writing a decoded private key out, which only the module-wide gate covers.
    let (decoded, public) = (sk(), pk());
    assert!(decoded.pub_key().unwrap() == public);
    let _ = (decoded.as_prehash::<H>(), public.as_prehash::<H>());
    let encoded: [u8; 64] = decoded.encode();
    assert!(SLHDSA_SHA2_128fPrivateKey::from_bytes(&encoded).unwrap() == decoded);
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(bouncycastle_digest::hmac::self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT calls the
    // functions below the gate, so the run does not wait on itself), the others wait for it, and
    // every service is given only after it has passed, its hashes' self-tests having run first.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            assert!(SLHDSA_SHA2_128f::keygen(&mut rng()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(SLHDSA_SHAKE_128f::keygen(&mut rng()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            let mut sig = Box::new([0u8; SIG_LEN]);
            assert_eq!(sk().sign_deterministic_out(b"first", &[], &mut sig), Ok(SIG_LEN));
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            let seed = [0x44u8; 16];
            let _ = SLHDSA_SHA2_128fPrivateKey::keygen_internal(&seed, &seed, &seed);
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
    });
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(bouncycastle_digest::hmac::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(bouncycastle_digest::sha3::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    assert_every_service_admitted();

    // A signer and a verifier made before an on-demand re-run still work after it.
    let (sk, pk) = (sk(), pk());
    let mut held = sk.as_prehash::<H>().create_signer_deterministic(&[]).unwrap();
    let mut verifier = pk.as_prehash::<H>().create_verifier(&[]).unwrap();
    held.do_update(b"before");
    verifier.do_update(b"before");
    assert_eq!(self_test(), Ok(()));
    held.do_update(b" and after");
    verifier.do_update(b" and after");
    let sig: [u8; SIG_LEN] = held.do_final().unwrap();
    assert_eq!(verifier.do_verify_final(&sig), Ok(()));

    // SLH-DSA stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..3 {
                    assert_eq!(self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            let (sk, pk) = (slhdsa_fips_common::sk(), slhdsa_fips_common::pk());
            let mut sig = Box::new([0u8; SIG_LEN]);
            for _ in 0..3 {
                sk.sign_deterministic_out(b"during", &[], &mut sig).unwrap();
                assert_eq!(pk.verify(b"during", &[], &sig[..]), Ok(()));
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
