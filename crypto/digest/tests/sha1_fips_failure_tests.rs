//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `sha1::self_test` check
//! that a wrong answer fails the SHA-1 KAT -- puts the module in the error state, which refuses
//! every new SHA-1 hash and HMAC-SHA-1 key, stops the ones that already exist, and cannot be
//! left by re-running. Its own test binary, as the error state is process-global and permanent.

#[path = "sha1_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::HashError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::symmetric_key::{MACGenerationKey, MACVerificationKey};
use bouncycastle_core::traits::{Hash, MACGenerator, Suspendable};
use bouncycastle_digest::sha1::{SHA1, self_test, self_test_status};
use fips_helpers::{RFC2202_DATA, assert_every_sha1_hash_refused, hmac_key, panics};

#[test]
fn a_failure_stops_new_and_existing_hashes_for_good() {
    assert_eq!(self_test(), Ok(()));
    let suspended = SHA1::new().suspend();
    let mut held = SHA1::new();
    held.do_update(b"ab");
    let copy = held.clone();
    let partial = held.clone();
    let key = hmac_key().unwrap();
    let tag = key.mac(RFC2202_DATA);
    let mut worker = key.create_generator();
    worker.do_update(RFC2202_DATA);

    enter_error_state(SelfTestedAlgorithm::AES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_sha1_hash_refused(suspended, SelfTestStatus::Failed);
    // The panic names the algorithm whose failure put the module in the error state.
    let Err(payload) = std::panic::catch_unwind(SHA1::new) else { panic!("not refused") };
    let message = payload.downcast::<String>().unwrap();
    assert_eq!(
        *message,
        "SHA-1 cannot be used: the module is in the FIPS 140-3 error state since the AES \
         self-test failed"
    );
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA1, SelfTestStatus::Failed))
    );
    assert_every_sha1_hash_refused(suspended, SelfTestStatus::Failed);

    // The hashes made before the failure produce nothing more: an update, a final and a suspend
    // each panic, and a partial-bit final, which returns a `Result`, refuses with the error and
    // leaves nothing in its buffer.
    assert!(panics(|| held.do_update(b"c")));
    assert!(panics(|| copy.clone().do_final()));
    let refused = || Some(HashError::SelfTestNotPassed(SelfTestStatus::Failed));
    let mut out = [0xAAu8; 20];
    assert_eq!(partial.clone().do_final_partial_bits_out(0x80, 1, &mut out).err(), refused());
    assert_eq!(out, [0u8; 20]);
    assert_eq!(partial.do_final_partial_bits(0, 0).err(), refused());
    assert!(panics(|| copy.suspend()));

    // Nor do the HMAC-SHA-1 key and worker made before it.
    assert!(panics(|| key.mac(RFC2202_DATA)));
    assert!(panics(|| key.verify(RFC2202_DATA, &tag)));
    assert!(panics(|| worker.do_final()));
}
