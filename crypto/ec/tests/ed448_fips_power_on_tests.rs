//! With the `fips` feature: the first use of Ed448 runs the SHA-3 and Ed448 self-tests, and
//! is admitted once they have passed; several threads using it first at once, by different
//! services, all wait for the one run; on-demand re-runs pass again while Ed448 stays usable.
//! One test in its own binary, as the self-test status is process-global.

mod module_gate_common;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, DeterministicSigningKey, OneShotVerifyingKey,
};
use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey, PublicKey, SignatureSigner};
use bouncycastle_digest::sha3;
use bouncycastle_ec::ed448::{Ed448PrivateKey, Ed448PublicKey, self_test, self_test_status};
use bouncycastle_ec::{eccdh, ecdsa, ed25519};
use module_gate_common::{ed448, rng};
use std::sync::Barrier;

/// The public key of RFC 8032 Section 7.4, the "Blank" vector.
const RFC8032_PK: &str = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180";

#[test]
fn ed448_on_first_use_and_through_re_runs() {
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    // Decoding and encoding a public key, and an unfilled private key, run no self-test.
    let bytes = bouncycastle_core::hex::decode(RFC8032_PK).unwrap();
    let pk = Ed448PublicKey::from_bytes(&bytes).unwrap();
    assert_eq!(PublicKey::encode(&pk).as_slice(), bytes);
    let _ = Ed448PrivateKey::zeroized();
    assert_eq!(self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(sha3::self_test_status(), SelfTestStatus::NotRun);

    // First use, from several threads at once: one runs the self-test (the KAT bypasses the
    // gate, so the run does not wait on itself), the others wait for it, and each service is
    // admitted only after it has passed.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        s.spawn(|| {
            start.wait();
            assert!(Ed448PrivateKey::generate(&mut rng()).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(Ed448PrivateKey::from_bytes(&[0x42; 57]).is_ok());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(pk.verify(b"message", b"", &[0u8; 114]).is_err());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
        s.spawn(|| {
            start.wait();
            assert!(pk.as_prehash().verify(b"message", b"", &[0u8; 114]).is_err());
            assert_eq!(self_test_status(), SelfTestStatus::Passed);
        });
    });
    assert_eq!(sha3::self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
    // Every service of both forms, and no other self-test of the crate for them.
    ed448::make();
    assert_eq!(ecdsa::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(eccdh::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(ed25519::self_test_status(), SelfTestStatus::NotRun);

    // A signer made before an on-demand re-run still signs after it.
    let (pk, sk) = Ed448PrivateKey::generate(&mut rng()).unwrap();
    let mut held = sk.as_prehash().create_signer_deterministic(b"").unwrap();
    held.do_update(b"before");
    assert_eq!(self_test(), Ok(()));
    held.do_update(b" and after");
    let sig = held.do_final().unwrap();
    assert_eq!(pk.as_prehash().verify(b"before and after", b"", &sig), Ok(()));

    // Ed448 stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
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
                let sig = sk.sign_deterministic(b"during", b"").unwrap();
                assert_eq!(pk.verify(b"during", b"", &sig), Ok(()));
            }
        });
    });
    assert_eq!(self_test_status(), SelfTestStatus::Passed);
    assert_eq!(error_state(), None);
}
