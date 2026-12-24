//! `bouncycastle_utils::stack_wipe`'s wipe, checked directly: see `../check_stack_wipe.sh`.
//!
//! Each instance runs a call that writes a marker below the caller's stack pointer and then drops
//! the wipe's guard, over a painted stack, and the dead stack is copied out and judged:
//!
//! - the top: on x86-64 the 8 bytes directly below the stack pointer hold a return address into
//!   this program (`wipe_frame_top`'s own, its `call` made from the caller's frame) and the
//!   zeros start below them; elsewhere they start at the stack pointer;
//! - the bottom: the zeros themselves run unbroken, from their top, at least as long as the
//!   instance's size (`COUNT` values of `T` and `FIXED` words), and at least the 128 bytes
//!   `wipe_frame_top` writes;
//! - nothing of the marker is left below the stack pointer, seen as whole aligned words (a single
//!   byte of its value turns up in addresses and this program's own frames), so a marker cut to
//!   less than an aligned word is not seen;
//! - the zeros reach at least `OVERSHOOT` bytes beyond the size below the stack pointer;
//! - in the 16 bytes directly below the zeros, either nothing but the paint or, on x86-64, rule
//!   S's slot (`stack_wipe_slot.rs`): the return address of the wipe's last call, the `memcpy`
//!   that zeroes its frame.
//!
//! The instances are the sizes around a page of the whole frame, its margin included (one
//! word under, one page, one word over, two pages, and nine pages of rows and words); the same
//! around a page of the nominal size; none; one word; and the instances in `instances.rs`, which
//! `../list_stack_wipe_instances.py` writes from the symbols of the workspace's test programs and
//! CLIs and of the stack harnesses beside this one, and which a caller that adds a size writes
//! again. A frame a whole number of 4 KiB pages long is the one `wipe_frame` makes a word longer,
//! so that the word an x86-64 stack probe may `push` for its last 8 bytes lies in the array that
//! is zeroed.

use bouncycastle_utils::secret::ZeroizablePrimitive;
use bouncycastle_utils::stack_wipe::{MARGIN_WORDS, WipeStackBelowScaledOnDrop};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Passing instances, and those with rule S's slot below the zeros.
static PASSED: AtomicUsize = AtomicUsize::new(0);
static SLOTTED: AtomicUsize = AtomicUsize::new(0);
/// Controls that could not be built for the value in hand, reported and counted.
static SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[path = "../../stack_wipe_slot.rs"]
mod slot;

/// How far below the call the stack is painted and copied: more than the largest instance.
const DEPTH: usize = 512 * 1024;
/// The gap between the frame that takes the copy and the instance's first frame.
const PAD: usize = 16 * 1024;
const PAINT: u8 = 0xA5;
const MARK: u8 = 0x5C;
/// What `wipe_frame_top` writes below the caller's stack pointer, whatever the instance.
const TOP_BYTES: usize = 128;
/// What every frame carries beyond its size, in bytes: what decides which instances are page
/// multiples.
const MARGIN_BYTES: usize = MARGIN_WORDS * 8;
/// How far beyond its size every instance's zeros must reach below the caller's stack pointer:
/// the margin, and the 8 bytes every target's frame adds above its array at the least (on
/// x86-64 its return address, which the reach counts; on aarch64 the registers it saves). An
/// instance under 128 bytes is held by `wipe_frame_top`'s 128 bytes plus its own frame instead,
/// which the same floor covers. A margin one word short fails it.
const OVERSHOOT: usize = MARGIN_BYTES + 8;

#[inline(never)]
fn paint() {
    let mut frame = [PAINT; DEPTH + PAD];
    black_box(&mut frame);
}

/// Runs `f` with its frames starting `PAD` below this one, so that the frame of [`snapshot`]
/// does not land on them.
#[inline(never)]
fn run_deep(f: impl FnOnce() -> usize) -> usize {
    let mut pad = [0u8; PAD];
    black_box(&mut pad);
    f()
}

/// Copies the `DEPTH` bytes below this frame into `buf`, lowest address first, and returns the
/// address just above the copy.
#[inline(never)]
fn snapshot(buf: &mut [u8]) -> usize {
    let marker = 0u8;
    let top = black_box(&raw const marker as usize) & !15;
    let base = top - DEPTH;
    for (i, b) in buf.iter_mut().enumerate() {
        // SAFETY: none that Rust would recognise: this reads the stack below the current
        // frame, which no live object owns. It is what this program exists to do. The pages
        // are mapped, `paint` having written every byte of them, and nothing else writes below
        // the stack pointer of a thread that takes no signal.
        *b = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
    top
}

/// The capture of one run of `f`, which returns its stack pointer, and that stack pointer's
/// index in it.
#[inline(never)]
fn capture(f: impl FnOnce() -> usize) -> (Vec<u8>, usize) {
    let mut buf = vec![0u8; DEPTH];
    paint();
    let sp = run_deep(f);
    let top = snapshot(&mut buf);
    let index = sp.checked_sub(top - DEPTH).filter(|&i| i <= DEPTH);
    (buf, index.expect("the call's stack pointer lies outside the copy"))
}

/// The stack pointer of the function this is inlined into, which in a frame of fixed size is
/// the one every call it makes is made at.
#[inline(always)]
fn stack_pointer() -> usize {
    let sp: usize;
    // SAFETY: reads the stack pointer into a register; touches no memory.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags))
    };
    sp
}

/// Writes the marker over `D` bytes of a frame of its own, directly below its caller's.
#[inline(never)]
fn marked<const D: usize>() {
    let mut frame = [MARK; D];
    black_box(&mut frame);
}

/// The marker under the guard of `<T, COUNT, FIXED>`, the guard declared first as a caller
/// declares it; returns the stack pointer the calls were made at.
#[inline(never)]
fn guarded<T: ZeroizablePrimitive, const COUNT: usize, const FIXED: usize, const D: usize>() -> usize
{
    let _wipe = WipeStackBelowScaledOnDrop::<T, COUNT, FIXED>::new();
    let sp = stack_pointer();
    marked::<D>();
    sp
}

/// The marker with no guard: a control.
#[inline(never)]
fn unguarded<const D: usize>() -> usize {
    let sp = stack_pointer();
    marked::<D>();
    black_box(());
    sp
}

/// What a passing capture shows: how far below the stack pointer the zeros reach, and what lies
/// directly below them.
struct Judged {
    reach: usize,
    run_low: usize,
    below: String,
    slot: Option<slot::Slot>,
}

/// The checks of the module docs over `buf`, the stack pointer at `sp`, for an instance of
/// `size` bytes.
fn judge(buf: &[u8], sp: usize, size: usize) -> Result<Judged, String> {
    // The marker as whole aligned words below the stack pointer: a single byte of its value
    // turns up in addresses and in this program's own frames.
    let marks: Vec<usize> =
        (0..sp / 8).map(|w| w * 8).filter(|&k| buf[k..k + 8].iter().all(|&b| b == MARK)).collect();
    if let Some(&deepest) = marks.first() {
        return Err(format!(
            "marker: {} marker words left, the deepest {} bytes below the stack pointer",
            marks.len(),
            sp - deepest
        ));
    }
    let mut top = sp;
    if cfg!(target_arch = "x86_64") {
        let word = u64::from_le_bytes(buf[sp - 8..sp].try_into().unwrap());
        slot::is_return_address(word)
            .map_err(|e| format!("top: the word directly below the stack pointer: {e}"))?;
        top = sp - 8;
    }
    let run = buf[..top].iter().rev().take_while(|&&b| b == 0).count();
    if run == 0 {
        return Err("top: no zeros directly below the stack pointer".into());
    }
    let run_low = top - run;
    let reach = sp - run_low;
    // The run itself is held to the size, not the reach: on x86-64 the reach counts the return
    // word above the run, which no wipe writes.
    let required = size.max(TOP_BYTES);
    if run < required {
        return Err(format!("run: the zeros run {run} bytes, not {required}"));
    }
    if reach < size + OVERSHOOT {
        return Err(format!(
            "overshoot: the zeros reach {reach} bytes below the stack pointer, not the size {size} \
             and {OVERSHOOT} more"
        ));
    }
    let boundary = (run_low + 7) & !7;
    let (below, slot) = if buf[boundary - 16..boundary].iter().all(|&b| b == PAINT) {
        ("the paint".to_string(), None)
    } else {
        let s = slot::slot(buf, run_low, PAINT)
            .map_err(|e| format!("below: neither the paint nor the slot: {e}"))?;
        (format!("the slot {} bytes below", s.below), Some(s))
    };
    Ok(Judged { reach, run_low, below, slot })
}

/// Prints a control's result: it must fail, and for the reason `reason` (a part of the judge's
/// message), not for another.
fn control(
    failed: &mut bool,
    label: &str,
    what: &str,
    reason: &str,
    result: Result<Judged, String>,
) {
    match result {
        Err(why) if why.contains(reason) => {
            println!("  control  {label}: {what} fails as it should: {why}")
        }
        Err(why) => {
            println!("  FAIL control  {label}: {what} failed for another reason: {why}");
            *failed = true;
        }
        Ok(j) => {
            println!("  FAIL control  {label}: {what} passed (reach {})", j.reach);
            *failed = true;
        }
    }
}

/// Rule S's own refusals, on the first instance with a slot: its word changed in each way the
/// rule refuses, in a copy of the passing capture. Each must fail for its own reason.
fn slot_controls(
    failed: &mut bool,
    label: &str,
    buf: &[u8],
    sp: usize,
    size: usize,
    s: slot::Slot,
) {
    let (word, value) = (s.word, s.value);
    let boundary = word + s.below;
    let put = |b: &mut Vec<u8>, at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    // An address in the program's code with no call before it: the first after `main`'s entry
    // that the rule's own call check refuses (a function's first byte can follow a call, when
    // the function before it ends in one).
    let entry = (main as fn() as usize as u64..)
        .take(4096)
        .find(|&v| slot::is_return_address(v).is_err_and(|e| e.contains("not a call")))
        .expect("no address in main's first 4 KiB without a call before it");
    let mut cases: Vec<(&str, &str, Vec<u8>)> = Vec::new();
    let mut b = buf.to_vec();
    put(&mut b, word, 0x5a5a_0000_1234_5678);
    cases.push(("a word that is not a text address", "not in the program's own code", b));
    let mut b = buf.to_vec();
    put(&mut b, word, entry);
    println!("  (the address with no call before it: {entry:#x}; the slot's own: {value:#x})");
    cases.push(("a text address with no call before it", "not a call", b));
    let mut b = buf.to_vec();
    let other = if word == boundary - 8 { boundary - 16 } else { boundary - 8 };
    put(&mut b, other, value);
    cases.push(("two words below the boundary", "more than one word", b));
    // Moved across the aligned word 8 bytes below the boundary, by enough that its first and
    // last marked bytes, as the rule counts them (`slot::marked`), fall in two aligned words:
    // the slot's own value, and a fixture whose lowest byte is the paint, which the rule does
    // not count. The bytes it leaves are zeroed, not painted, so that the boundary the rule
    // rounds the zero run's low end up to stays where it is.
    for (what, v) in [
        ("the word moved off its alignment", value),
        ("a word with the paint in its lowest byte moved off its alignment", 0x0000_7f12_3456_78a5),
    ] {
        let bytes = u64::to_le_bytes(v);
        let marks: Vec<usize> = (0..8).filter(|&k| slot::marked(bytes[k], PAINT)).collect();
        let (Some(&first), Some(&last)) = (marks.first(), marks.last()) else { continue };
        if first == last {
            println!("  skipped control  {label}: {what}: one marked byte cannot straddle a word");
            SKIPPED.fetch_add(1, Relaxed);
            continue;
        }
        let mut b = buf.to_vec();
        b[word..word + 8].fill(0);
        let at = boundary - 8 - (first + 1);
        b[at..at + 8].copy_from_slice(&bytes);
        cases.push((what, "more than one word", b));
    }
    let mut b = buf.to_vec();
    b[word..word + 8].fill(PAINT);
    put(&mut b, boundary - 16, value);
    b[boundary - 8] = 0;
    cases.push((
        "something other than the paint between the word and the boundary",
        "something other than the paint",
        b,
    ));
    for (what, reason, b) in cases {
        control(failed, label, what, reason, judge(&b, sp, size));
    }
}

/// One instance: the pass and its four controls.
fn instance(
    failed: &mut bool,
    label: &str,
    size: usize,
    pass: fn() -> usize,
    deep: fn() -> usize,
    short: fn() -> usize,
) {
    let (buf, sp) = capture(pass);
    match judge(&buf, sp, size) {
        Ok(j) => {
            // A whole frame a page multiple, which `wipe_frame` makes a word longer.
            let page = (size + MARGIN_BYTES).is_multiple_of(4096);
            println!(
                "ok  {label}: size {size}{}, zeros reach {} bytes below the stack pointer ({} \
                 over), below them {}",
                if page { " (frame a page multiple)" } else { "" },
                j.reach,
                j.reach as isize - size as isize,
                j.below
            );
            PASSED.fetch_add(1, Relaxed);
            if j.below.starts_with("the slot") {
                if SLOTTED.fetch_add(1, Relaxed) == 0 {
                    slot_controls(failed, label, &buf, sp, size, j.slot.unwrap());
                }
                // The slot's sources unreadable: rule S fails closed and the word is a violation.
                let unread = slot::read_own_text("/nonexistent", "/nonexistent");
                match slot::slot_in(&unread, &buf, j.run_low, PAINT) {
                    Err(why) if why.starts_with("the mappings") => println!(
                        "  control  {label}: the slot with its sources unreadable fails as it \
                         should: {why}"
                    ),
                    other => {
                        println!(
                            "  FAIL control  {label}: the slot with its sources unreadable: \
                             {other:?}"
                        );
                        *failed = true;
                    }
                }
            }
            // The run cut short inside the span the size requires: by one byte, and by the 8
            // bytes a return word above it would make up if the reach were held instead.
            let top = if cfg!(target_arch = "x86_64") { sp - 8 } else { sp };
            let required = size.max(TOP_BYTES);
            for (what, cut) in
                [("one byte of the zeros unwritten", 1), ("the zeros 8 bytes short", 8)]
            {
                let mut gapped = buf.clone();
                let g = top - required + cut - 1;
                assert!(g >= j.run_low);
                gapped[g] = PAINT;
                control(failed, label, what, "run", judge(&gapped, sp, size));
            }
            // The reach cut below the overshoot while the run still covers the size.
            if size >= TOP_BYTES + OVERSHOOT {
                let mut gapped = buf.clone();
                let g = sp - size - OVERSHOOT + 1;
                assert!(g >= j.run_low);
                gapped[g] = PAINT;
                control(
                    failed,
                    label,
                    "the reach 2 bytes short of the overshoot",
                    "overshoot",
                    judge(&gapped, sp, size),
                );
            }
        }
        Err(why) => {
            println!("FAIL  {label}: size {size}: {why}");
            *failed = true;
        }
    }
    let (buf, sp) = capture(deep);
    control(failed, label, "a marker 4 KiB deeper than the size", "marker", judge(&buf, sp, size));
    let (buf, sp) = capture(unguarded::<64>);
    control(failed, label, "a marker with no guard", "marker", judge(&buf, sp, size));
    // The wipe of no rows and no words writes its margin and the at most 40 bytes its frame keeps
    // above it, which cover `wipe_frame_top`'s 128 bytes; a size beyond the margin and those 128
    // is past it.
    if size > MARGIN_BYTES + TOP_BYTES {
        let (buf, sp) = capture(short);
        control(failed, label, "the wipe of no rows and no words", "run", judge(&buf, sp, size));
    }
}

macro_rules! instance {
    ($failed:expr, $label:expr, $t:ty, $count:expr, $fixed:expr) => {{
        const SIZE: usize = $count * size_of::<$t>() + $fixed * 8;
        const MARKED: usize = if SIZE > TOP_BYTES { SIZE } else { TOP_BYTES } - 64;
        instance(
            $failed,
            $label,
            SIZE,
            guarded::<$t, $count, $fixed, MARKED>,
            guarded::<$t, $count, $fixed, { SIZE + 4096 }>,
            guarded::<u64, 0, 0, 64>,
        );
    }};
}

mod instances;

fn main() {
    println!(
        "stack_wipe over a painted stack, {} {}",
        std::env::consts::ARCH,
        if cfg!(debug_assertions) { "debug" } else { "release" }
    );
    if cfg!(debug_assertions) {
        // The guard's drop is a call of its own in an unoptimised build, so the wipe's frames
        // start below that call's, not at the caller's stack pointer; the sizes are for an
        // optimised build in any case.
        println!("not run: a debug build is not covered");
        std::process::exit(2);
    }
    let mut failed = false;
    let f = &mut failed;
    // The sizes around a page of the whole frame (size + MARGIN_BYTES): one word under, one page,
    // one word over, two pages, and nine pages of rows and words.
    instance!(f, "frame one word under a page", u64, 0, 479);
    instance!(f, "frame one page", u64, 0, 480);
    instance!(f, "frame one word over a page", u64, 0, 481);
    instance!(f, "frame two pages", u64, 0, 992);
    instance!(f, "frame nine pages of rows and words", [u64; 128], 34, 224);
    // The same around a page of the nominal size.
    instance!(f, "size one word under a page", u64, 0, 511);
    instance!(f, "size one page", u64, 0, 512);
    instance!(f, "size one word over a page", u64, 0, 513);
    instance!(f, "size two pages", u64, 0, 1024);
    instance!(f, "size nine pages of rows and words", [u64; 128], 34, 256);
    instance!(f, "no rows, no words", u64, 0, 0);
    instance!(f, "smallest: one word", u64, 0, 1);
    // Either side of a 16-byte multiple of the whole frame, with and without 32-byte rows: where
    // a compiler that placed the frame's fields as separate objects could align one for vector
    // stores and leave a gap beside it.
    instance!(f, "16-byte sweep: two words", u64, 0, 2);
    instance!(f, "16-byte sweep: three words", u64, 0, 3);
    instance!(f, "16-byte sweep: four words", u64, 0, 4);
    instance!(f, "16-byte sweep: five words", u64, 0, 5);
    instance!(f, "16-byte sweep: one row, 63 words", [u64; 4], 1, 63);
    instance!(f, "16-byte sweep: one row, 64 words", [u64; 4], 1, 64);
    instance!(f, "16-byte sweep: three rows, 63 words", [u64; 4], 3, 63);
    instance!(f, "16-byte sweep: three rows, 65 words", [u64; 4], 3, 65);
    instance!(f, "16-byte sweep: four rows, 64 words", [u64; 4], 4, 64);
    // Not a product shape: the instance where rustc 1.100 on x86-64 leaves an alignment gap
    // between the frame's fields if they are written separately (see `Frame` in stack_wipe.rs).
    instance!(f, "<[u64; 4], 3, 64>", [u64; 4], 3, 64);
    // A wipe of the workspace whose frame is four pages, and one only a build with `fips` holds:
    // ECDSA's pair-wise consistency test on P-521.
    instance!(f, "P-521 pair-wise consistency test", [u64; 9], 224, 0);
    // The instances of the programs `../list_stack_wipe_instances.py` was run over.
    instances::run(f);
    let slotted = SLOTTED.load(Relaxed);
    println!("{} controls skipped", SKIPPED.load(Relaxed));
    println!(
        "{} instances passed, {slotted} with the slot below the zeros (rule 4: any off x86-64 \
         fails; on x86-64 the count is the compiler's, reported)",
        PASSED.load(Relaxed)
    );
    if slotted != 0 && !cfg!(target_arch = "x86_64") {
        println!("FAIL  a slot was excepted off x86-64");
        failed = true;
    }
    // On x86-64 the count is the compiler's: the wipe zeroes its frame through a `memcpy` call,
    // whose return address stays below the zeros, so it is reported, not required. Rule S's
    // refusals run on the first instance that has a slot.
    if slotted == 0 && cfg!(target_arch = "x86_64") {
        println!(
            "      no instance had the slot on x86-64, so rule S's refusals had nothing to run on \
             (reported, not a failure)"
        );
    }
    if failed {
        println!("FAILED");
        std::process::exit(1);
    }
    println!("passed");
}
