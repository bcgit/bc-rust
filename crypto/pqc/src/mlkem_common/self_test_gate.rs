//! What the self-tests of `pqc::mlkem` and `pqc::mlkem_lowmemory` share beyond their known
//! answers: the run of a self-test behind the ones it needs, the gate over a status, its panic,
//! and the randomness of the pair-wise consistency test. Each module holds its own status and
//! known-answer test. Only compiled with the `fips` cargo feature.

use bouncycastle_core::errors::KEMError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestStatusCell, error_state};
use bouncycastle_digest::integrity;

/// 𝑚 of the pair-wise consistency test's encapsulation (FIPS 203, Algorithm 17). It is a
/// fixed, public value: the test asks whether the decapsulation key recovers what was
/// encapsulated to the encapsulation key, and its shared secret is discarded.
pub(crate) const PCT_M: [u8; 32] = *b"ML-KEM pairwise consistency test";

/// What a failed pair-wise consistency test reports.
pub(crate) const PCT_FAILED: KEMError = KEMError::ConsistencyCheckFailed(
    "ML-KEM pair-wise consistency test failed: the generated key pair is not returned",
);

/// Runs `kat` under `status`, after the SHA-3 self-test if that has not passed: ML-KEM's G, H, J
/// and its samplers are `bouncycastle-digest`'s SHA3-256, SHA3-512, SHAKE128 and SHAKE256,
/// through that crate's public, gated types, whose gate would otherwise run the self-test from
/// inside the known-answer test and panic there if it failed.
pub(crate) fn run_self_test(
    status: &SelfTestStatusCell,
    kat: impl FnOnce() -> bool,
) -> Result<(), SelfTestError> {
    // In the error state the cell refuses by itself, naming its own algorithm.
    if error_state().is_none()
        && bouncycastle_digest::sha3::self_test_status() != SelfTestStatus::Passed
    {
        bouncycastle_digest::sha3::self_test()?;
    }
    // The software integrity test passes before any other algorithm is offered, and the gate
    // admits only once this self-test has passed.
    #[cfg(bouncycastle_fips_integrity)]
    if error_state().is_none() {
        integrity::require_passed()?;
    }
    status.run(kat)
}

/// The gate over `status`, whose self-test is `self_test`. It admits only in `Passed`. On first
/// use (`NotRun`) it runs the self-test itself, and while another thread's first run is in
/// progress (`Running`) it waits for that run; either way it then admits or refuses on the
/// result. `Failed`, and the module error state, refuse without running anything.
#[inline]
pub(crate) fn require_passed(
    status: &SelfTestStatusCell,
    self_test: fn() -> Result<(), SelfTestError>,
) -> Result<(), KEMError> {
    match status.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => integrity::module_gate().map_err(KEMError::SelfTestNotPassed),
        SelfTestStatus::NotRun | SelfTestStatus::Running => first_use(self_test),
        SelfTestStatus::Failed => Err(KEMError::SelfTestNotPassed(SelfTestStatus::Failed)),
    }
}

/// The gate at a first use: the self-test, out of line so that its frames are not the gated
/// operation's.
#[cold]
#[inline(never)]
fn first_use(self_test: fn() -> Result<(), SelfTestError>) -> Result<(), KEMError> {
    match self_test() {
        // It has passed now: the module-wide gate, as in `Passed`.
        Ok(()) => integrity::module_gate().map_err(KEMError::SelfTestNotPassed),
        // `Failed`, or `NotRun` in a validated build with no start-up call yet.
        Err(e) => Err(KEMError::SelfTestNotPassed(e.status())),
    }
}

/// The panic of a gate that refused in a function that returns no `Result`: the module-wide
/// gate's, which names the error state, a failed software integrity test or a validated build's
/// missing start-up call, or else the refusal.
#[cold]
#[inline(never)]
pub(crate) fn refuse(service: &str, refusal: KEMError) -> ! {
    integrity::require_module_gate(service);
    panic!("{service} cannot be used: its FIPS 140-3 self-test has not passed ({refusal:?})")
}
