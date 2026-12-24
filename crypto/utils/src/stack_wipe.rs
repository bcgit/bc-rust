//! Stack wipes for code that runs a secret-bearing computation in a frame of its own and then
//! overwrites the stack that computation used. The caller runs the computation in a
//! never-inlined function, so that everything it and its callees spill or stage lies below the
//! caller's frame, and calls a wipe next.
//!
//! How much to overwrite is each caller's, by measurement, beside its constants. The sizes are
//! for an optimised build: an unoptimised build's frames are larger and are not covered.
//!
//! A measurement is of one compiler, one target and one build, so every wipe overwrites
//! [`MARGIN_WORDS`] more than it is asked for: the least size that passes a stack check still
//! has that much room. The sizes callers state, and the thresholds beside them, are without
//! the margin. It is a margin and no guarantee: the wipes are best effort, and the stack
//! checks (`dev_scripts/check_*_stack.sh`) are what says they still reach.
//!
//! A wipe whose size and margin come to a multiple of 4096 bytes overwrites one word more: see
//! `wipe_frame`.

use crate::secret::{Secret, ZeroizablePrimitive, zeroize_in_place};
use core::marker::PhantomData;

/// Overwrites `WORDS` 64-bit words of the stack that the previous call made from the caller's
/// frame used, by taking frames of its own over the same memory and wiping them.
///
/// Mutants note: replacing this or [`wipe_stack_below_scaled`]'s body with `()` is missed by
/// `cargo test`; only the stack checks (`dev_scripts/check_*_stack.sh`) see a wipe that does
/// nothing.
#[inline(always)]
pub fn wipe_stack_below<const WORDS: usize>() {
    wipe_stack_below_scaled::<u64, 0, WORDS>();
}

/// As [`wipe_stack_below`], for a computation whose stack grows with a size parameter (a curve's
/// or a modulus's width): `COUNT` values of `T`, the limb array of the size in hand, for the part
/// that scales, and `FIXED` words for the part that does not.
#[inline(always)]
pub fn wipe_stack_below_scaled<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize>() {
    // Both calls are made from the caller's frame, at the same stack pointer. `wipe_frame`'s
    // array lies below its return address, the registers it saves and any alignment padding,
    // so it never writes the top few words of the region; `wipe_frame_top` writes those.
    wipe_frame::<T, COUNT, FIXED>();
    wipe_frame_top();
    // Keeps `wipe_frame_top` from being a tail call, which would run it after the caller's frame
    // is released, higher up the stack than `wipe_frame`.
    core::hint::black_box(());
}

/// What every wipe overwrites past the size it is asked for, in 64-bit words: 256 bytes, four
/// times the 64 bytes by which one operation's stack use differed between two builds of the
/// same source with the same compiler (DHKEM P-521 encapsulation, arm64, rustc 1.88).
///
/// Mutants note: a smaller value is missed by `cargo test` and by the stack checks, whose
/// sizes pass without a margin.
pub const MARGIN_WORDS: usize = 32;

/// The array [`wipe_frame`] overwrites, as one local, so that no slot of that frame lies between
/// its parts. `PAD` is 0, or 1 where [`wipe_frame`] needs a word more.
#[derive(Clone, Copy)]
#[repr(C)]
struct Frame<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize, const PAD: usize> {
    scaled: [T; COUNT],
    fixed: [u64; FIXED],
    margin: [u64; MARGIN_WORDS],
    pad: [u64; PAD],
}

impl<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize, const PAD: usize>
    ZeroizablePrimitive for Frame<T, COUNT, FIXED, PAD>
{
    const ZEROED: Self = Frame {
        scaled: [T::ZEROED; COUNT],
        fixed: [0; FIXED],
        margin: [0; MARGIN_WORDS],
        pad: [0; PAD],
    };
}

/// The step in which a stack probe takes a frame, in bytes (x86-64, aarch64).
const PROBE_BYTES: usize = 4096;

/// Takes a frame of [`Frame`] and overwrites it. Never inlined: the frame is the point.
/// Mutants note: a body of `()` is missed by `cargo test`, as [`wipe_stack_below`]'s is.
#[inline(never)]
fn wipe_frame<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize>() {
    // No padding between the arrays.
    const { assert!(size_of::<T>().is_multiple_of(8)) };
    // On x86-64 the stack probe takes a frame in steps of `PROBE_BYTES` and what is left over
    // after them with a `sub`, or, when that is one word, with a `push` of a register, which
    // writes the register's value there (rustc 1.88 and 1.100). This function's frame is its
    // array and at most a word of alignment padding below it, so a pushed word lies outside
    // the array only when the array is a multiple of `PROBE_BYTES` and the padding is the whole
    // of what is left over. Such an array is made a word longer: either that word is the one
    // pushed, and is zeroed, or more than a word is left over and nothing is pushed.
    if const { size_of::<Frame<T, COUNT, FIXED, 0>>().is_multiple_of(PROBE_BYTES) } {
        let _frame = Secret::<Frame<T, COUNT, FIXED, 1>>::new();
    } else {
        let _frame = Secret::<Frame<T, COUNT, FIXED, 0>>::new();
    }
}

/// How much [`wipe_frame_top`] overwrites, in 64-bit words: more than [`wipe_frame`] keeps above
/// its array, which is at most 40 bytes (aarch64; 16 on x86-64 and thumbv6m, 8 on riscv32i) at
/// every size this workspace wipes.
const TOP_WORDS: usize = 16;

/// Overwrites the `TOP_WORDS` words below the caller's stack pointer. A leaf that saves no
/// callee-saved register, written one word at a time, not through `memcpy`, so that it stays
/// one: its array then starts directly below the return address (x86-64), the frame record (`r7`
/// and `lr` on thumbv6m) or the caller's stack pointer itself (aarch64, riscv32i). Never inlined:
/// the frame is the point. Mutants note: a body of `()` is missed by `cargo test`, as
/// [`wipe_stack_below`]'s is.
#[inline(never)]
fn wipe_frame_top() {
    // The initialiser's stores are not elided before the volatile pass, so each word is written
    // twice; safe Rust has no uninitialised array to write once.
    let mut top = [0u64; TOP_WORDS];
    for word in top.iter_mut() {
        zeroize_in_place(word);
    }
}

/// [`wipe_stack_below`] when it is dropped: declared first in a function, so that the wipe runs
/// after that function's result has been written and its other locals dropped.
pub struct WipeStackBelowOnDrop<const WORDS: usize>;

impl<const WORDS: usize> Drop for WipeStackBelowOnDrop<WORDS> {
    // Inlined, so that the wipe's frames start at the stack pointer of the function holding the
    // guard rather than below a frame of this.
    #[inline(always)]
    fn drop(&mut self) {
        wipe_stack_below::<WORDS>();
    }
}

/// [`wipe_stack_below_scaled`] when it is dropped, for a function whose result is itself the
/// secret and is returned by value. Such a function ends with the call that does the work, so
/// that the result is written to where the function's own caller wants it and not staged in
/// this frame, and declares this first, so that the wipe runs after that call has returned:
///
/// ```text
/// let _wipe = WipeStackBelowScaledOnDrop::<T, COUNT, FIXED>::new();
/// the_work_in_own_frame(..)
/// ```
pub struct WipeStackBelowScaledOnDrop<
    T: ZeroizablePrimitive,
    const COUNT: usize,
    const FIXED: usize,
>(PhantomData<T>);

impl<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize>
    WipeStackBelowScaledOnDrop<T, COUNT, FIXED>
{
    /// The guard; the wipe runs when it is dropped.
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize> Drop
    for WipeStackBelowScaledOnDrop<T, COUNT, FIXED>
{
    // Inlined, as [`WipeStackBelowOnDrop`]'s is.
    #[inline(always)]
    fn drop(&mut self) {
        wipe_stack_below_scaled::<T, COUNT, FIXED>();
    }
}

/// Runs `f` in a frame of its own, never inlined, and then [`wipe_stack_below`], so that what `f`
/// and its callees leave lies below the caller's frame, where the wipe reaches it. An `R` returned
/// through memory (a key, a `Result` holding one) is written straight to where the caller keeps
/// it, not held in this frame across the wipe and then copied, which would leave a copy above the
/// wiped stack. One returned in registers (a `Result<usize, _>`, a 16-byte array on x86-64) is
/// held across the wipe in a callee-saved register or in this frame, above the wiped stack: a
/// secret `R` must not be one that fits in registers.
pub fn in_wiped_frame<const WORDS: usize, R>(f: impl FnOnce() -> R) -> R {
    let _wipe = WipeStackBelowOnDrop::<WORDS>;
    in_own_frame(f)
}

/// [`in_wiped_frame`] with [`wipe_stack_below_scaled`]. What `f` returns is the only thing that
/// leaves the wiped frame: `f` builds the whole value the caller needs (a key's `Result`, a
/// signature), and the value is written to where the caller keeps it, not staged in a frame
/// above the wiped ones.
pub fn in_wiped_frame_scaled<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize, R>(
    f: impl FnOnce() -> R,
) -> R {
    let _wipe = WipeStackBelowScaledOnDrop::<T, COUNT, FIXED>::new();
    in_own_frame(f)
}

#[inline(never)]
fn in_own_frame<R>(f: impl FnOnce() -> R) -> R {
    f()
}
