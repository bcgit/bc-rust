//! Types shared by the FIPS 140-3 cryptographic algorithm self-tests (CASTs).
//!
//! Only present with the `fips` cargo feature. [`SelfTestStatusCell`] runs one algorithm's
//! known-answer test and records the result; [`SelfTestStatus`] is what it records,
//! [`SelfTestedAlgorithm`] names the algorithm, and [`SelfTestError`] is what a self-test reports.
//! Each algorithm crate keeps its cell in a private `static`, so only that crate can record a
//! pass for its algorithm. `bouncycastle-fips` runs the self-tests and documents the requirements
//! they implement.
//!
//! The one piece of state kept here is the module error state ([`enter_error_state`],
//! [`error_state`]): a failure of any self-test stops every self-tested algorithm, so every
//! algorithm's gate reads the same flag, which can be set and never cleared.
//!
//! The feature needs a target with atomic compare-and-swap on bytes (`target_has_atomic = "8"`),
//! which `thumbv6m` and some other small cores lack.

use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(target_has_atomic = "8"))]
compile_error!(
    "the `fips` feature of bouncycastle-core needs atomic compare-and-swap on bytes, \
     which this target does not have"
);

/// Where one algorithm's self-test stands.
///
/// A service of the algorithm may be used only in [`SelfTestStatus::Passed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SelfTestStatus {
    /// The self-test has not been run since the program started.
    NotRun = 0,
    /// The self-test is being run for the first time.
    Running = 1,
    /// The last run of the self-test produced its known answer.
    Passed = 2,
    /// A run of the self-test did not produce its known answer, or the module is in the error
    /// state.
    Failed = 3,
}

impl SelfTestStatus {
    /// The status as a `u8`, the form [`SelfTestStatusCell`] stores it in.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The status a `u8` from [`SelfTestStatus::as_u8`] encodes, or `None` for any other value.
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::NotRun),
            1 => Some(Self::Running),
            2 => Some(Self::Passed),
            3 => Some(Self::Failed),
            _ => None,
        }
    }
}

/// One algorithm's self-test status, for a private `static` in the crate that implements the
/// algorithm. The only way to [`SelfTestStatus::Passed`] is a [`SelfTestStatusCell::run`] whose
/// known-answer test returned `true`, so the crate that owns the `static` decides what passing
/// means.
///
/// Starts as [`SelfTestStatus::NotRun`]. The first run reads [`SelfTestStatus::Running`]; a re-run
/// of a self-test that has passed keeps reading [`SelfTestStatus::Passed`] until it finishes, so
/// the algorithm stays available while its periodic self-test runs (FIPS 140-3 IG 10.3.E
/// Resolution 5: a repeated CAST "may be run in the background without the need for inhibiting
/// data output"). Once the module is in the error state ([`error_state`]) every cell reads
/// [`SelfTestStatus::Failed`], whichever algorithm failed.
#[derive(Debug)]
pub struct SelfTestStatusCell {
    status: AtomicU8,
    algorithm: SelfTestedAlgorithm,
}

impl SelfTestStatusCell {
    /// A cell for `algorithm`'s self-test, holding [`SelfTestStatus::NotRun`].
    pub const fn new(algorithm: SelfTestedAlgorithm) -> Self {
        Self { status: AtomicU8::new(SelfTestStatus::NotRun.as_u8()), algorithm }
    }

    /// The current status: [`SelfTestStatus::Failed`] in the module error state, otherwise where
    /// this algorithm's self-test stands. A status written by a run on one thread is seen by
    /// every later `get` on any thread.
    pub fn get(&self) -> SelfTestStatus {
        if error_state().is_some() {
            return SelfTestStatus::Failed;
        }
        match self.status.load(Ordering::Acquire) {
            RERUNNING => SelfTestStatus::Passed,
            // Only this type writes `status`, and only `as_u8` values or RERUNNING, so `from_u8`
            // cannot fail; `Failed` is the safe reading should that ever stop being true.
            stored => SelfTestStatus::from_u8(stored).unwrap_or(SelfTestStatus::Failed),
        }
    }

    /// Runs `kat`, the algorithm's known-answer test, and records the result: `true` moves the
    /// status to [`SelfTestStatus::Passed`]; `false`, or a panic out of `kat`, moves it to
    /// [`SelfTestStatus::Failed`] and puts the whole module in the error state
    /// ([`enter_error_state`]) naming this cell's algorithm. Only one thread runs it at a time: a
    /// call made while another thread's run is in progress waits for that run to finish and
    /// reports its result, without running `kat` itself.
    ///
    /// # Errors
    /// * [`SelfTestError::KnownAnswerMismatch`] if `kat` returned `false`.
    /// * [`SelfTestError::NotPassed`] with [`SelfTestStatus::Failed`], without running `kat`, if
    ///   the module is in the error state, or if it entered the error state while `kat` (or the
    ///   run waited for) ran, whichever algorithm failed.
    pub fn run(&self, kat: impl FnOnce() -> bool) -> Result<(), SelfTestError> {
        if !self.claim()? {
            // Another thread's run finished while this call waited: its result is this call's.
            return self.result();
        }
        // Until `forget` disarms it, dropping the guard -- which only happens if `kat` unwinds --
        // records a failure, so a panicking KAT cannot leave the status at Running, which no
        // later run could claim and the gates would refuse for good without saying why.
        let guard = FailOnUnwind(self);
        let passed = kat();
        core::mem::forget(guard);
        if !passed {
            self.fail();
            return Err(SelfTestError::KnownAnswerMismatch(self.algorithm));
        }
        self.status.store(SelfTestStatus::Passed.as_u8(), Ordering::Release);
        // Not `Ok(())`: the module may have entered the error state while `kat` ran.
        self.result()
    }

    /// `Ok` if the status is [`SelfTestStatus::Passed`], else the status as an error.
    fn result(&self) -> Result<(), SelfTestError> {
        match self.get() {
            SelfTestStatus::Passed => Ok(()),
            other => Err(SelfTestError::NotPassed(self.algorithm, other)),
        }
    }

    /// Claims the run, atomically, so that two threads calling [`Self::run`] at once do not both
    /// run the KAT: NotRun becomes Running, Passed becomes RERUNNING. `Ok(true)` once claimed;
    /// `Ok(false)` if another thread's run was in progress, after waiting for it to finish.
    /// Failed, and the module error state, refuse.
    fn claim(&self) -> Result<bool, SelfTestError> {
        const NOT_RUN: u8 = SelfTestStatus::NotRun.as_u8();
        const RUNNING: u8 = SelfTestStatus::Running.as_u8();
        const PASSED: u8 = SelfTestStatus::Passed.as_u8();
        loop {
            if error_state().is_some() {
                return Err(SelfTestError::NotPassed(self.algorithm, SelfTestStatus::Failed));
            }
            let current = self.status.load(Ordering::Acquire);
            let claimed = match current {
                NOT_RUN => RUNNING,
                PASSED => RERUNNING,
                RUNNING | RERUNNING => {
                    // A KAT takes microseconds, and the guard in `run` ends the run even if it
                    // panics, so this spins briefly; no_std has no way to block instead.
                    while matches!(self.status.load(Ordering::Acquire), RUNNING | RERUNNING) {
                        core::hint::spin_loop();
                    }
                    return Ok(false);
                }
                _ => return Err(SelfTestError::NotPassed(self.algorithm, SelfTestStatus::Failed)),
            };
            if self
                .status
                .compare_exchange_weak(current, claimed, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(true);
            }
        }
    }

    /// Records a failure of this algorithm: its own status, and the module error state.
    fn fail(&self) {
        self.status.store(SelfTestStatus::Failed.as_u8(), Ordering::Release);
        enter_error_state(self.algorithm);
    }
}

/// The stored value of a re-run of a self-test that had passed, which [`SelfTestStatusCell::get`]
/// reports as [`SelfTestStatus::Passed`]. Outside the range of [`SelfTestStatus::as_u8`].
const RERUNNING: u8 = 4;

/// Records a failure if dropped; see [`SelfTestStatusCell::run`].
struct FailOnUnwind<'a>(&'a SelfTestStatusCell);

impl Drop for FailOnUnwind<'_> {
    fn drop(&mut self) {
        self.0.fail();
    }
}

/// An algorithm that has its own self-test, named as FIPS 140-3 IG 10.3.A names the CASTs.
///
/// One algorithm's self-test covers every mode and key size of it the library offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelfTestedAlgorithm {
    /// AES (FIPS 197), in every mode and key size.
    AES,
    /// Three-key Triple-DES, TDEA (SP 800-67 Rev. 2), in every mode. Two-key TDEA, which this
    /// library offers for legacy decryption only, is outside the self-test.
    TDES,
}

impl SelfTestedAlgorithm {
    /// Every self-tested algorithm, in the order the self-tests run.
    pub const ALL: [Self; 2] = [Self::AES, Self::TDES];

    /// The algorithm's position in [`Self::ALL`].
    const fn index(self) -> u8 {
        match self {
            Self::AES => 0,
            Self::TDES => 1,
        }
    }

    /// The algorithm's name as the self-test reports it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AES => "AES",
            Self::TDES => "Triple-DES",
        }
    }
}

/// Why a self-test, or a service waiting on one, could not go ahead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelfTestError {
    /// The algorithm's self-test computed a value other than its known answer.
    KnownAnswerMismatch(SelfTestedAlgorithm),
    /// The algorithm's self-test has not passed: it is in the given status, which is never
    /// [`SelfTestStatus::Passed`].
    NotPassed(SelfTestedAlgorithm, SelfTestStatus),
}

/// The module error state: `NO_ERROR`, or the index in [`SelfTestedAlgorithm::ALL`] of the
/// algorithm whose failure entered it. Private, and written only by [`enter_error_state`], which
/// never clears it.
static ERROR_STATE: AtomicU8 = AtomicU8::new(NO_ERROR);
const NO_ERROR: u8 = u8::MAX;

/// Puts the whole module in the error state for the rest of the life of the process, naming
/// `cause` as the algorithm whose self-test failed. From then on every self-tested algorithm
/// reports [`SelfTestStatus::Failed`], refuses to create services, and refuses to run its
/// self-test again; only a restart of the program leaves the error state.
///
/// Only the first cause is kept: once the module is in the error state, a later call changes
/// nothing. Nothing can take the module out of the error state, so any code may call this to stop
/// the module, and none can use it to start one.
pub fn enter_error_state(cause: SelfTestedAlgorithm) {
    // Losing the exchange means an earlier failure is already recorded, which is the one kept.
    let _ =
        ERROR_STATE.compare_exchange(NO_ERROR, cause.index(), Ordering::AcqRel, Ordering::Acquire);
}

/// The algorithm whose failure put the module in the error state, or `None` if it is not in it.
pub fn error_state() -> Option<SelfTestedAlgorithm> {
    // Only `enter_error_state` writes ERROR_STATE, and only NO_ERROR (which `ALL.get` maps to
    // None) or an index into ALL.
    SelfTestedAlgorithm::ALL.get(usize::from(ERROR_STATE.load(Ordering::Acquire))).copied()
}

/// The check an operation of a self-tested algorithm makes before it produces output, so that
/// keys and workers that already exist stop when the module enters the error state (data output
/// is inhibited in it: AS03.07, quoted in the `bouncycastle-fips` crate docs, "Requirements").
///
/// # Panics
/// If the module is in the error state, naming `algorithm` and the algorithm whose failure
/// entered it. The operations this guards return no error for it, so a panic is the only refusal
/// they can give.
pub fn assert_operational(algorithm: SelfTestedAlgorithm) {
    if let Some(cause) = error_state() {
        panic!(
            "{} cannot be used: the module is in the FIPS 140-3 error state since the {} \
             self-test failed",
            algorithm.name(),
            cause.name()
        );
    }
}

// The error state stores a cause as its index, and a process can enter the error state only once,
// so an integration test can round-trip one cause per test binary; this checks every index.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_is_the_position_in_all() {
        for (i, algorithm) in SelfTestedAlgorithm::ALL.iter().enumerate() {
            assert_eq!(usize::from(algorithm.index()), i, "{}", algorithm.name());
        }
    }
}
