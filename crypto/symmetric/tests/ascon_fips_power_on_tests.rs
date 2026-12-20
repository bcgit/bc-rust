//! With the `fips` feature: the first Ascon hash or XOF runs the Ascon-Hash256 self-test, and only
//! that one, and the first Ascon-AEAD128 key the Ascon-AEAD128 one; each is made once its
//! self-test has passed; several threads using Ascon first at once all wait for the one run;
//! on-demand re-runs pass again while Ascon stays usable. One test in its own binary, as the
//! self-test statuses are process-global.

#[path = "ascon_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::fips::{SelfTestStatus, error_state};
use bouncycastle_core::symmetric_key::AEADEncryptionKey;
use bouncycastle_core::traits::{AEADCipherEncryptor, Hash, HashOneShot, SymmetricCipherEncryptor};
use bouncycastle_symmetric::aes;
use bouncycastle_symmetric::ascon::{
    AsconHash256, aead_self_test, aead_self_test_status, hash_self_test, hash_self_test_status,
};
use fips_helpers::{
    HASH256_TC52, encrypt_and_decrypt_with_a_new_key, key, make_every_ascon_hash_object,
};
use std::sync::Barrier;

#[test]
fn ascon_on_first_use_and_through_re_runs() {
    assert_eq!(hash_self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(aead_self_test_status(), SelfTestStatus::NotRun);

    // First use of the hashes, from several threads at once: one runs the Ascon-Hash256
    // self-test (the KAT's own objects bypass the gate, so the run does not wait on itself), the
    // others wait for it, and the AEAD self-test is not run.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                let (msg, md) = HASH256_TC52;
                assert_eq!(AsconHash256::hash(&msg), md);
                assert_eq!(hash_self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(aead_self_test_status(), SelfTestStatus::NotRun);
    make_every_ascon_hash_object();

    // First use of Ascon-AEAD128, likewise; no other algorithm's self-test is run.
    let start = Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                start.wait();
                encrypt_and_decrypt_with_a_new_key();
                assert_eq!(aead_self_test_status(), SelfTestStatus::Passed);
            });
        }
    });
    assert_eq!(aes::self_test_status(), SelfTestStatus::NotRun);
    assert_eq!(error_state(), None);

    // On demand: the re-runs pass again, and a hash and an encryption begun before them finish
    // after.
    let mut held = AsconHash256::new();
    held.do_update(b"ab");
    let key = key().unwrap();
    let mut enc = key.create_encryptor_nonce(&[1; 16]);
    enc.do_update_aad(b"ad").unwrap();
    assert_eq!(hash_self_test(), Ok(()));
    assert_eq!(aead_self_test(), Ok(()));
    held.do_update(b"c");
    assert_eq!(held.do_final(), AsconHash256::hash(b"abc"));
    let mut ct = [0u8; 4];
    assert_eq!(enc.do_encrypt_out(b"text", &mut ct), Ok(4));
    assert!(enc.do_encrypt_final_detached_out(&mut [0u8; 16]).is_ok());
    assert_eq!(hash_self_test_status(), SelfTestStatus::Passed);
    assert_eq!(aead_self_test_status(), SelfTestStatus::Passed);

    // Ascon stays available while re-runs run on other threads (IG 10.3.E Resolution 5).
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                for _ in 0..50 {
                    assert_eq!(hash_self_test(), Ok(()));
                    assert_eq!(aead_self_test(), Ok(()));
                }
            });
        }
        s.spawn(|| {
            for _ in 0..200 {
                make_every_ascon_hash_object();
                encrypt_and_decrypt_with_a_new_key();
            }
        });
    });
    assert_eq!(error_state(), None);
}
