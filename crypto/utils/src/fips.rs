//! The FIPS 140-3 self-test status, here rather than in `bouncycastle-core` so that
//! [`SuspendableError`](crate::suspendable_state::SuspendableError) can carry it. Only present
//! with the `fips` cargo feature. `bouncycastle-core` re-exports it as
//! `bouncycastle_core::fips::SelfTestStatus`, beside the rest of the self-test types, and that is
//! the path to use.

/// Where one algorithm's self-test stands.
///
/// A service of the algorithm may be used only in [`SelfTestStatus::Passed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SelfTestStatus {
    /// The self-test has not been run since the program started.
    NotRun = 0,
    /// The self-test is being run for the first time, or, for a pre-operational self-test, run
    /// again.
    Running = 1,
    /// The last run of the self-test produced its known answer.
    Passed = 2,
    /// A run of the self-test did not produce its known answer, or the module is in the error
    /// state.
    Failed = 3,
}

impl SelfTestStatus {
    /// The status as a `u8`, the form `bouncycastle_core::fips::SelfTestStatusCell` stores it in.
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
