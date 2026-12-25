//! What the self-tests of `pqc::mldsa` and `pqc::mldsa_lowmemory` share beyond their known
//! answers: the run of a self-test behind the one it needs, the gate over a status, its panic,
//! and the message representative of the pair-wise consistency test. Each module holds its own
//! status and known-answer test. Only compiled with the `fips` cargo feature.

use crate::mldsa_common::mu_builder::MuBuilder;
use crate::mldsa_common::{H, MLDSA_MU_LEN, MLDSA_TR_LEN};
use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::fips::{SelfTestError, SelfTestStatus, SelfTestStatusCell, error_state};
use bouncycastle_core::traits::Hash;
use bouncycastle_digest::integrity;

/// The message the pair-wise consistency test signs and verifies, with an empty context string.
/// It is a fixed, public value: the test asks whether the public key verifies what the private
/// key signed, and its signature is discarded.
/// An argument only this crate can give: what keeps a method of a public trait, which a bound
/// on the trait reaches from anywhere, from being called outside the crate.
#[derive(Clone, Copy)]
pub(crate) struct CrateOnly;

pub(crate) const PCT_MSG: [u8; 32] = *b"ML-DSA pairwise consistency test";

/// The message representative of [`PCT_MSG`] under the public key hash `tr` (FIPS 204,
/// Algorithm 2, line 10 and Algorithm 7, line 6), as the keys' signers and verifiers build it.
pub(crate) fn pct_mu(tr: &[u8; MLDSA_TR_LEN]) -> Option<[u8; MLDSA_MU_LEN]> {
    let mut mu = MuBuilder::from_tr(tr, &[]).ok()?;
    mu.do_update(&PCT_MSG);
    Some(mu.do_final())
}

/// The message representative of a known-answer test: 𝜇 ← H(𝑡𝑟 ‖ 𝑀′, 64) (FIPS 204, Algorithm
/// 7, line 6, and Algorithm 8, line 7) of the vector's 𝑀′, which `sign_internal` and
/// `verify_internal` are handed in its place.
pub(crate) fn kat_mu(tr: &[u8; MLDSA_TR_LEN], m_prime: &[u8]) -> [u8; MLDSA_MU_LEN] {
    let mut h = H::new();
    h.do_update(tr);
    h.do_update(m_prime);
    let mut mu = [0u8; MLDSA_MU_LEN];
    // H is SHAKE256, whose `Hash` output is its first 64 bytes.
    h.do_final_out(&mut mu);
    mu
}

/// Runs `kat` under `status`, after the SHA-3 self-test if that has not passed: ML-DSA's H and G
/// are `bouncycastle-digest`'s SHAKE256 and SHAKE128, through that crate's public, gated types,
/// whose gate would otherwise run the self-test from inside the known-answer test and panic
/// there if it failed.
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
) -> Result<(), SignatureError> {
    match status.get() {
        // Its own self-test has passed: the module-wide gate holds the call while the software
        // integrity test runs again.
        SelfTestStatus::Passed => {
            integrity::module_gate().map_err(SignatureError::SelfTestNotPassed)
        }
        SelfTestStatus::NotRun | SelfTestStatus::Running => first_use(self_test),
        SelfTestStatus::Failed => Err(SignatureError::SelfTestNotPassed(SelfTestStatus::Failed)),
    }
}

/// The gate at a first use: the self-test, out of line so that its frames are not the gated
/// operation's.
#[cold]
#[inline(never)]
fn first_use(self_test: fn() -> Result<(), SelfTestError>) -> Result<(), SignatureError> {
    match self_test() {
        // It has passed now: the module-wide gate, as in `Passed`.
        Ok(()) => integrity::module_gate().map_err(SignatureError::SelfTestNotPassed),
        // `Failed`, or `NotRun` in a validated build with no start-up call yet.
        Err(e) => Err(SignatureError::SelfTestNotPassed(e.status())),
    }
}

/// The panic of a gate that refused in a function that returns no `Result`: the module-wide
/// gate's, which names the error state, a failed software integrity test or a validated build's
/// missing start-up call, or else the refusal.
#[cold]
#[inline(never)]
pub(crate) fn refuse(service: &str, refusal: SignatureError) -> ! {
    integrity::require_module_gate(service);
    panic!("{service} cannot be used: its FIPS 140-3 self-test has not passed ({refusal:?})")
}
