//! The heap blocks an operation allocates while it is measured: where each is and how long.
//! An operation that allocates what it returns (TSS1's `recombine`) keeps the block's address in
//! a frame, and the allocator need not hand the two runs one address, so the comparison of the
//! two runs is given each run's blocks to know such a word by ([`crate::same_block`]).
//!
//! The global allocator is the system's, which notes what it hands out between [`start`] and
//! [`stop`]. A note is a store to a static: it allocates nothing, and the frame it gives the
//! call to the allocator saves a register the system's allocator saves as well.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

/// How many blocks of one run are noted. A run that allocates more has only its first noted,
/// and an address in a later one is not known for one.
const MAX_BLOCKS: usize = 16;

static NOTING: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static BLOCKS: [[AtomicUsize; 2]; MAX_BLOCKS] =
    [const { [AtomicUsize::new(0), AtomicUsize::new(0)] }; MAX_BLOCKS];

struct Noting;

#[global_allocator]
static ALLOCATOR: Noting = Noting;

#[inline(always)]
fn note(block: *mut u8, len: usize) {
    if NOTING.load(Relaxed) && !block.is_null() {
        let n = COUNT.fetch_add(1, Relaxed);
        if let Some([at, block_len]) = BLOCKS.get(n) {
            at.store(block as usize, Relaxed);
            block_len.store(len, Relaxed);
        }
    }
}

// SAFETY: every call is the system allocator's, with the arguments it was given.
unsafe impl GlobalAlloc for Noting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `System::alloc`'s.
        let block = unsafe { System.alloc(layout) };
        note(block, layout.size());
        block
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `System::alloc_zeroed`'s.
        let block = unsafe { System.alloc_zeroed(layout) };
        note(block, layout.size());
        block
    }

    unsafe fn realloc(&self, old: *mut u8, layout: Layout, len: usize) -> *mut u8 {
        // SAFETY: the caller's contract is `System::realloc`'s.
        let block = unsafe { System.realloc(old, layout, len) };
        note(block, len);
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract is `System::dealloc`'s.
        unsafe { System.dealloc(block, layout) }
    }
}

/// From here to [`stop`], each block handed out is noted, the first being the first of a run.
#[inline(always)]
pub(crate) fn start() {
    COUNT.store(0, Relaxed);
    NOTING.store(true, Relaxed);
}

#[inline(always)]
pub(crate) fn stop() {
    NOTING.store(false, Relaxed);
}

/// The address and length of each block noted in the last run, in the order they were handed
/// out.
pub(crate) fn noted() -> Vec<(u64, u64)> {
    BLOCKS[..COUNT.load(Relaxed).min(MAX_BLOCKS)]
        .iter()
        .map(|[at, len]| (at.load(Relaxed) as u64, len.load(Relaxed) as u64))
        .collect()
}
