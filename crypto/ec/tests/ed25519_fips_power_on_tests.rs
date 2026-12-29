//! With the `fips` feature: the first use of Ed25519 runs the SHA-512 and Ed25519 self-tests, and
//! is admitted once they have passed; several threads using it first at once, by different
//! services, all wait for the one run; on-demand re-runs pass again while Ed25519 stays usable.
//! One test in its own binary, as the self-test status is process-global.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey,
};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey, SignatureSigner};
use bouncycastle_digest::sha2::sha512_self_test_status;
use bouncycastle_ec::ed25519::{Ed25519PrivateKey, Ed25519PublicKey, self_test, self_test_status};
use bouncycastle_ec::{eccdh, ecdsa};
use module_gate_common::{ed25519, rng};
use std::sync::Barrier;

/// The public key of RFC 8032 Section 7.1, TEST 1.
const RFC8032_PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

#[test]
fn ed25519_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // Decoding and encoding a public key, and an unfilled private key, run no self-test.
    let bytes = bouncycastle_core::hex::decode(RFC8032_PK).unwrap();
    let pk = Ed25519PublicKey::from_bytes(&bytes).unwrap();
    assert_eq!(PublicKey::encode(&pk).as_slice(), bytes);
    let _ = Ed25519PrivateKey::zeroized();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT bypasses the
    // gate, so the run does not wait on itself), the others wait for it, and each service is
    // admitted only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            assert!(Ed25519PrivateKey::generate(&mut rng()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(Ed25519PrivateKey::from_bytes(&[0x42; 32]).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(pk.verify(b"message", (), &[0u8; 64]).is_err());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(pk.as_prehash().verify(b"message", b"", &[0u8; 64]).is_err());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
    });
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    // Every service of both forms, and no other self-test of the crate for them.
    ed25519::make();
    assert_eq!(ecdsa::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(eccdh::self_test_status(), SelfTestStatus::NotRun);

    // A signer made before an on-demand re-run still signs after it.
    let (pk, sk) = Ed25519PrivateKey::generate(&mut rng()).unwrap();
    let mut held = sk.as_prehash().create_signer_deterministic(b"").unwrap();
    held.do_update(b"before");
    assert_eq!(self_test(), Ok(()));
    held.do_update(b" and after");
    let sig = held.do_final().unwrap();
    assert_eq!(pk.as_prehash().verify(b"before and after", b"", &sig), Ok(()));

    // Ed25519 stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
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
                let sig = sk.sign_deterministic(b"during", ()).unwrap();
                assert_eq!(pk.verify(b"during", (), &sig), Ok(()));
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
