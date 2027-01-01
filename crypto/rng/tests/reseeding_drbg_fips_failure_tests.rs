//! With the `fips` feature: a source's failure ends the `ReseedingDRBG` that met it and does not
//! put the module in its error state; in that state a `ReseedingDRBG` is neither made nor
//! gives output, and its source is asked for nothing; and a source that fails as the module enters
//! that state ends its DRBG as at any other time. Its own test binary, as the error state is
//! process-global and permanent.

#[path = "reseeding_drbg_common/counted.rs"]
mod counted;
#[path = "hash_drbg_common/fips_helpers.rs"]
mod fips_helpers;

use bouncycastle_core::errors::{EntropySourceError, RNGError};
use bouncycastle_core::fips::{SelfTestedAlgorithm, enter_error_state, error_state};
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::{
    EntropySource, EntropySupplied, HashDRBG_SHA256, ReseedPolicy, ReseedingDRBG,
};
use counted::{Counted, INSTANTIATED};
use fips_helpers::panic_message;
use std::cell::Cell;

/// A source that counts its calls.
struct Counting<'a>(&'a Cell<u32>);

impl EntropySource for Counting<'_> {
    fn get_entropy_out(
        &mut self,
        _min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        self.0.set(self.0.get() + 1);
        out.fill(0x5A);
        Ok(EntropySupplied { len: out.len(), entropy_bits: 8 * out.len() })
    }

    fn is_prediction_resistant(&self) -> bool {
        true
    }
}

/// A source that gives one seed and then fails, having called the function it holds.
struct Failing(bool, fn());

impl EntropySource for Failing {
    fn get_entropy_out(
        &mut self,
        _min_entropy_bits: usize,
        out: &mut [u8],
    ) -> Result<EntropySupplied, EntropySourceError> {
        if std::mem::replace(&mut self.0, true) {
            self.1();
            return Err(EntropySourceError::Failed("a health test"));
        }
        out.fill(0x5A);
        Ok(EntropySupplied { len: out.len(), entropy_bits: 8 * out.len() })
    }
}

/// A Hash_DRBG over [`Failing`].
fn failing(at_failure: fn()) -> ReseedingDRBG<Counted<HashDRBG_SHA256>, Failing> {
    ReseedingDRBG::new(Failing(false, at_failure), b"", ReseedPolicy::EndOfSeedLife).unwrap()
}

#[test]
fn the_error_state_stops_it_before_its_source_is_asked() {
    let calls = Cell::new(0);
    let new = |policy| ReseedingDRBG::<HashDRBG_SHA256, _>::new(Counting(&calls), b"", policy);
    let mut each = new(ReseedPolicy::PredictionResistance).unwrap();
    let mut seldom = new(ReseedPolicy::EndOfSeedLife).unwrap();
    each.next_int().unwrap();
    seldom.next_int().unwrap();
    assert_eq!(calls.get(), 3);

    // A failed source is no self-test's failure: the other DRBGs go on, and so does the module.
    let mut failed = failing(|| ());
    let error = || RNGError::EntropySourceError(EntropySourceError::Failed("a health test"));
    assert_eq!(failed.reseed_now(b""), Err(error()));
    assert_eq!(failed.next_int(), Err(error()));
    assert_eq!(error_state(), None);
    seldom.next_int().unwrap();

    // The module enters the error state while the source is asked, and the source fails: the error
    // is the source's, the state goes, and later calls give that error and do not panic.
    let mut failed = failing(|| enter_error_state(SelfTestedAlgorithm::TDES));
    assert_eq!(INSTANTIATED.get(), 1);
    assert_eq!(failed.reseed_now(b""), Err(error()));
    assert_eq!(error_state(), Some(SelfTestedAlgorithm::TDES));
    assert_eq!(INSTANTIATED.get(), 0);
    assert_eq!(failed.reseed_now(b""), Err(error()));
    assert_eq!(failed.next_int(), Err(error()));

    let refused = |message: Option<String>| {
        let message = message.expect("a panic");
        assert!(message.contains("cannot be used: "), "{message}");
    };
    let mut out = [0xAA; 16];
    refused(panic_message(|| each.next_bytes_out(&mut out)));
    assert_eq!(out, [0; 16]);
    refused(panic_message(|| each.reseed_now(b"")));
    refused(panic_message(|| seldom.next_int()));
    refused(panic_message(|| seldom.reseed_now(b"")));
    refused(panic_message(|| new(ReseedPolicy::EndOfSeedLife).is_ok()));
    assert_eq!(calls.get(), 3);
}
