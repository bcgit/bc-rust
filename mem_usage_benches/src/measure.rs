//! How a bench isolates the operation it measures, so that massif's one peak for the run is
//! that operation's. The benches whose tables are massif's use it: `bench_tls_mem_usage`,
//! `bench_any_private_key_mem_usage`, `bench_mlkem_mem_usage`, `bench_mldsa_mem_usage`,
//! `bench_slhdsa_mem_usage`, `bench_rsa_mem_usage`, `bench_ccm_mem_usage`, `bench_lms_mem_usage`
//! and `bench_argon2_mem_usage`. The others have a `measure` of their own with no padding, which
//! massif cannot read under start-up's peak, and their tables are not massif's: they are sums
//! of frames down the deepest call chain or depths found by painting the stack, as each says.
//!
//! massif reports the deepest the stack went in the whole process, counted from where the
//! process started. That is not what an operation used: the dynamic loader reaches 7.7 kB
//! before `main` (the whole of `bench_do_nothing`'s peak), a bench's setup may reach further
//! than its operation does, and the operation itself starts some way down, below `main`, the
//! bench function and the inputs that function holds. So [`measure`] runs the operation below
//! [`PAD`] bytes of unused stack, deeper than start-up and any setup reach, and with the
//! argument `baseline` enters the same frame, runs nothing and exits. The difference between the
//! peaks of the two runs is the stack used below the return address of the closure's call: the
//! closure's frame and everything under it, and not the 8 bytes of that return address, since
//! the baseline's own deepest point is a return address at the same depth.
//!
//! ```text
//! cargo build --release -p mem_usage_benches --bin <bench>
//! valgrind --tool=massif --heap=no --stacks=yes --peak-inaccuracy=0.0 --massif-out-file=run.out -- target/release/<bench> > /dev/null
//! valgrind --tool=massif --heap=no --stacks=yes --peak-inaccuracy=0.0 --massif-out-file=baseline.out -- target/release/<bench> baseline > /dev/null
//! for f in run.out baseline.out; do grep mem_stacks_B $f | cut -d= -f2 | sort -n | tail -1; done
//! ```
//!
//! `--peak-inaccuracy=0.0` is not optional: massif otherwise keeps a peak only to within 1% of
//! the stack, which is 10 kB under the padding. `.claude/skills/memory-hygiene-in-rust/scripts/massif_peak.sh`
//! does both runs for a list of bench functions. A peak less `bench_do_nothing`'s is not this
//! figure: it is out by the 7.7 kB of start-up less the depth the operation started at, in
//! either direction, and reads nothing at all for an operation that stays above start-up's peak.

use std::hint::black_box;

/// The unused stack an operation is measured below, in bytes: more than the process's start-up
/// or the setup of any bench here reaches.
pub const PAD: usize = 1 << 20;

/// The argument of a baseline run.
pub const BASELINE: &str = "baseline";

/// Whether this is a baseline run: one with the argument [`BASELINE`].
pub fn is_baseline() -> bool {
    std::env::args().any(|argument| argument == BASELINE)
}

/// Calls `f`, if `run`, below [`PAD`] bytes of stack. The frame is the same one whatever is
/// measured, since this is not generic: a baseline run differs from a measuring one in the call
/// of `f` and in nothing above it. [`measure`] is this for every bench that need not go on
/// after a baseline.
#[inline(never)]
pub fn below_pad(f: &mut dyn FnMut(), run: bool) {
    let mut pad = [0u8; PAD];
    black_box(&mut pad);
    // Opaque, so that the call stays a call and the operation's frame stays out of this one.
    let f = black_box(f);
    if run {
        f();
    }
    // Read after the call, so that the call is not a tail call made with this frame released.
    black_box(&mut pad);
}

/// Runs the operation under measurement in a frame of its own below [`PAD`] bytes of stack.
/// A baseline run enters that frame without running the operation and ends there, since what
/// follows in a bench may need what the operation made.
///
/// The closure returns nothing, so no result is copied back across the boundary, and what it
/// borrows was made by the caller, out of the figure.
pub fn measure(f: impl FnOnce()) {
    let mut f = Some(f);
    let run = !is_baseline();
    below_pad(&mut || (f.take().expect("called once"))(), run);
    if !run {
        std::process::exit(0);
    }
}
