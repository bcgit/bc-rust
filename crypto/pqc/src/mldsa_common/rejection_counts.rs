//! Counts, in the unit tests of a `fips` build only, of what the rejection sampling loop of each
//! module's `sign_internal` (FIPS 204, Algorithm 7, lines 10 to 32) did on this thread: the
//! rounds it ran and the rounds each check ended. The self-tests' unit tests read them to show
//! which checks their signing vector takes. They can also have the check on 𝐳 reject nothing,
//! which is how the signature the self-tests' verification must refuse for its 𝐳 is made.

extern crate std;

use core::cell::Cell;

/// What a round of the loop did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Round {
    /// A round began.
    Began = 0,
    /// Rejected on ‖𝐳‖∞ ≥ 𝛾1 − 𝛽 (line 23).
    Z = 1,
    /// Rejected on ‖𝐫0‖∞ ≥ 𝛾2 − 𝛽 (line 23).
    R0 = 2,
    /// Rejected on ‖⟨⟨𝑐𝐭0⟩⟩‖∞ ≥ 𝛾2 (line 28).
    Ct0 = 3,
    /// Rejected on more than 𝜔 ones in 𝐡 (line 28).
    Hint = 4,
}

std::thread_local! {
    static COUNTS: Cell<[usize; 5]> = const { Cell::new([0; 5]) };
    static Z_CHECK_OFF: Cell<bool> = const { Cell::new(false) };
}

/// Whether the check on 𝐳 is to reject nothing on this thread.
pub(crate) fn z_check_is_off() -> bool {
    Z_CHECK_OFF.get()
}

/// What `sign` gives with the check ‖𝐳‖∞ ≥ 𝛾1 − 𝛽 of line 23 rejecting nothing: the candidate
/// signature of the first round that no other check rejects.
pub(crate) fn without_the_z_check<T>(sign: impl FnOnce() -> T) -> T {
    Z_CHECK_OFF.set(true);
    let out = sign();
    Z_CHECK_OFF.set(false);
    out
}

/// Counts one more of `what`.
pub(crate) fn count(what: Round) {
    COUNTS.with(|counts| {
        let mut now = counts.get();
        now[what as usize] += 1;
        counts.set(now);
    });
}

/// What `sign` did: the rounds it ran, and how many of them the checks on 𝐳, 𝐫0, 𝑐𝐭0 and the
/// hint each rejected, in that order.
pub(crate) fn counted<T>(sign: impl FnOnce() -> T) -> (T, [usize; 5]) {
    let before = COUNTS.get();
    let out = sign();
    let after = COUNTS.get();
    (out, core::array::from_fn(|i| after[i] - before[i]))
}
