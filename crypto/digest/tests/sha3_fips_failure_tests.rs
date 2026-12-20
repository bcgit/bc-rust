//! With the `fips` feature: a self-test failure after power-on -- another algorithm's, which is
//! the only one a test outside the crate can force; the unit tests in `sha3::self_test` check
//! that a wrong answer fails the SHA-3 KAT -- puts the module in the error state, which refuses
//! every new SHA-3-family object, stops the ones that already exist, and cannot be left by
//! re-running. Its own test binary, as the error state is process-global and permanent.

#[path = "sha3_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::{HashError, SuspendableError};
use bouncycastle_core::fips::{
    SelfTestError, SelfTestStatus, SelfTestedAlgorithm, enter_error_state, error_state,
};
use bouncycastle_core::symmetric_key::MACGenerationKey;
use bouncycastle_core::traits::{Hash, Suspendable, XOF, XOFSqueezer};
use bouncycastle_digest::sha3::{
    CSHAKE128, KMACXOF256, ParallelHash128, ParallelHashXOF256, SHA3_256, SHA3_384, SHAKE128,
    SHAKE256, TupleHash256, self_test, self_test_status,
};
use fips_helpers::{assert_every_sha3_family_object_refused, kmac_key, kmacxof, panics};
use std::num::NonZeroUsize;

#[test]
fn a_failure_stops_new_and_existing_objects_for_good() {
    assert_eq!(self_test(), Ok(()));
    let suspended = SHA3_384::new().suspend();
    let mut held = SHA3_256::new();
    held.do_update(b"ab");
    let (copy, partial) = (held.clone(), held.clone());
    let mut shake = SHAKE128::new();
    shake.do_update(b"ab");
    let mut squeezer = shake.clone().into_squeezer();
    let _ = squeezer.do_output(1);
    let kmac = kmac_key().unwrap();
    // One of each kind whose partial-bit final returns a `Result`, and a suspended state of each
    // kind of SHA-3-family object.
    let block = NonZeroUsize::new(8).unwrap();
    let cshake = CSHAKE128::new(b"", b"S");
    let parallel = ParallelHash128::<32>::new(block, b"");
    let parallel_xof = ParallelHashXOF256::new(block, b"");
    let kmac_xof = kmacxof().unwrap();
    let shake_state = SHAKE256::new().suspend();
    let cshake_state = cshake.clone().suspend();
    let kmac_xof_state = kmac_xof.clone().suspend();
    let tuple_state = TupleHash256::<32>::new(b"").suspend();
    let parallel_state = parallel.clone().suspend();

    enter_error_state(SelfTestedAlgorithm::AES);

    assert_eq!(error_state(), Some(SelfTestedAlgorithm::AES));
    assert_eq!(self_test_status(), SelfTestStatus::Failed);
    assert_every_sha3_family_object_refused(SelfTestStatus::Failed);
    let resume_refused = || Some(SuspendableError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(SHA3_384::from_suspended(suspended).err(), resume_refused());
    assert_eq!(SHAKE256::from_suspended(shake_state).err(), resume_refused());
    assert_eq!(CSHAKE128::from_suspended(cshake_state).err(), resume_refused());
    assert_eq!(KMACXOF256::from_suspended(kmac_xof_state).err(), resume_refused());
    assert_eq!(TupleHash256::<32>::from_suspended(tuple_state).err(), resume_refused());
    assert_eq!(ParallelHash128::<32>::from_suspended(parallel_state).err(), resume_refused());
    // The panic names the algorithm whose failure put the module in the error state.
    let Err(payload) = std::panic::catch_unwind(SHA3_256::new) else { panic!("not refused") };
    let message = payload.downcast::<String>().unwrap();
    assert!(message.contains("since the AES self-test failed"), "{message}");
    // A re-run does not run and cannot clear it.
    assert_eq!(
        self_test(),
        Err(SelfTestError::NotPassed(SelfTestedAlgorithm::SHA3, SelfTestStatus::Failed))
    );
    assert_every_sha3_family_object_refused(SelfTestStatus::Failed);

    // The objects made before the failure produce nothing more: an update, a final, a suspend,
    // a squeeze and a MAC each panic, and a partial-bit final, which returns a `Result`, refuses
    // with the error, whole bytes or not.
    assert!(panics(|| held.do_update(b"c")));
    assert!(panics(|| copy.clone().do_final()));
    let refused = || Some(HashError::SelfTestNotPassed(SelfTestStatus::Failed));
    assert_eq!(partial.clone().do_final_partial_bits(0x80, 1).err(), refused());
    assert_eq!(partial.do_final_partial_bits(0, 0).err(), refused());
    assert_eq!(shake.clone().do_final_partial_bits(0x80, 1).err(), refused());
    assert_eq!(cshake.clone().do_final_partial_bits(0x80, 1).err(), refused());
    assert_eq!(kmac_xof.clone().do_final_partial_bits(0, 0).err(), refused());
    assert_eq!(parallel.clone().do_final_partial_bits(0, 0).err(), refused());
    assert_eq!(parallel_xof.clone().do_final_partial_bits(0, 0).err(), refused());
    assert!(panics(|| copy.suspend()));
    assert!(panics(|| shake.clone().into_squeezer()));
    assert!(panics(|| squeezer.do_output(1)));
    assert!(panics(|| kmac.mac(b"")));
}
