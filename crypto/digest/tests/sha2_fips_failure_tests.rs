//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `sha2::self_test` check
//! that a wrong answer fails the SHA-2 KATs -- puts the module in the error state, which refuses
//! every new SHA-2 hash, stops the hashes that already exist, and cannot be left by re-running.
//! Its own test binary, as the error state is process-global and permanent.

#[path = "sha2_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::HashError;
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::traits::{Hash, Suspendable};
use bouncycastle_digest::sha2::{
    SHA224, SHA256, SHA384, SHA512, sha256_self_test, sha256_self_test_status, sha512_self_test,
    sha512_self_test_status,
};
use fips_helpers::{
    assert_every_sha256_family_hash_refused, assert_every_sha512_family_hash_refused, panics,
};

#[test]
fn a_failure_stops_new_and_existing_hashes_for_good() {
    assert_eq!(sha256_self_test(), Ok(()));
    assert_eq!(sha512_self_test(), Ok(()));
    let suspended256 = SHA256::new().suspend();
    let suspended512 = SHA512::new().suspend();
    let mut held256 = SHA224::new();
    held256.do_update(b"ab");
    let mut held512 = SHA384::new();
    held512.do_update(b"ab");
    let (copy256, copy512) = (held256.clone(), held512.clone());
    let (partial256, partial512) = (held256.clone(), held512.clone());

    enter_error_state(SelfTestedAlgorithm::AES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(sha256_self_test_status(), SelfTestStatus::Failed);
    assert_eq!(sha512_self_test_status(), SelfTestStatus::Failed);
    assert_every_sha256_family_hash_refused(suspended256, SelfTestStatus::Failed);
    assert_every_sha512_family_hash_refused(suspended512, SelfTestStatus::Failed);
    // The panic names the algorithm whose failure put the module in the error state.
    let Err(payload) = std::panic::catch_unwind(SHA256::new) else { panic!("not refused") };
    let message = payload.downcast::<String>().unwrap();
    assert!(message.contains("since the AES self-test failed"), "{message}");
    // A re-run does not run and cannot clear it.
    assert_eq!(
        sha256_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA256, SelfTestStatus::Failed))
    );
    assert_eq!(
        sha512_self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA512, SelfTestStatus::Failed))
    );
    assert_every_sha256_family_hash_refused(suspended256, SelfTestStatus::Failed);

    // The hashes made before the failure produce nothing more: an update, a final and a suspend
    // each panic, and a partial-bit final, which returns a `Result`, refuses with the error and
    // leaves nothing in its buffer.
    assert!(panics(|| held256.do_update(b"c")));
    assert!(panics(|| held512.do_update(b"c")));
    assert!(panics(|| copy256.clone().do_final()));
    assert!(panics(|| copy512.clone().do_final()));
    let refused = || Some(HashError::SelfTestNotPassed(SelfTestStatus::Failed));
    let mut out = [0xAAu8; 64];
    assert_eq!(partial256.clone().do_final_partial_bits_out(0x80, 1, &mut out).err(), refused());
    assert_eq!(out, [0u8; 64]);
    out = [0xAAu8; 64];
    assert_eq!(partial512.clone().do_final_partial_bits_out(0x80, 1, &mut out).err(), refused());
    assert_eq!(out, [0u8; 64]);
    assert_eq!(partial256.do_final_partial_bits(0, 0).err(), refused());
    assert_eq!(partial512.do_final_partial_bits(0, 0).err(), refused());
    assert!(panics(|| copy256.suspend()));
    assert!(panics(|| copy512.suspend()));
}
