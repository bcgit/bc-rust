//! Where a value returned by value lies, and how a check reads it for secrets, defined once here.
//! `frodokem_slot_harness` includes this file as its `result_slot` module; a tool that holds a
//! by-value form to what it returns includes it the same way.
//!
//! The slot. A function that returns `R` by value writes it to the place its caller hands it:
//! the caller's result slot. Here that place is a heap allocation of `R`, painted with a known
//! byte, written through [`into_slot`], which is never inlined. Whether the compiler passes the
//! allocation to the call as the return address or has the call write a temporary in
//! [`into_slot`]'s frame and copies it over is the compiler's choice. That temporary is the
//! caller's, as the library's docs have it ("the caller's result slot"), so either way what is
//! read here is what reached the caller: every byte of `R`, its padding and an enum's unused
//! payload included.
//!
//! The paint matters twice. The slot is painted before each call, so that nothing in it is
//! older than the call. The stack is painted too, by the caller, before each call, at the depth
//! the call runs at: otherwise a temporary of the call's could begin holding an earlier call's
//! value and carry it into the slot.
//!
//! The search. Each secret ([`Secret`]) has a unit width, the bytes of one of its elements as
//! they are held: 1 for bytes and 8-bit coefficients, 2 for 16-bit coefficients. Every window
//! of [`window_units`] units is taken from it at every unit offset, and a window in which fewer
//! than half of the units are non-zero is skipped, a run of zero elements being too common to
//! name the secret. The rule counts zero units, not zero or 0xff bytes: a small 16-bit
//! coefficient's high byte is always 0x00 or 0xff, so a byte rule would skip every window of a
//! matrix of them, which is the derived secret a key check exists for. The slot's windows of
//! each length, at every byte offset, that are neither all the slot's paint nor all zero are
//! put in a set, and each searched window of a secret is looked up in it as exact bytes. A
//! secret marked required must have a searched window, or the line fails; one marked held (a
//! value the returned key or result holds) must be seen in a success's slot, each on its own,
//! or the success is blind.
//!
//! What it misses: a copy of a secret shorter than one window, and a copy in another width or
//! stride than the ones a check names (S^T as 32-bit values, say, or every other row of it).
//!
//! A check that uses it owes three controls: a success whose held secrets must each be found,
//! or the check is blind; a refusal that may carry a success's value into its slot, which must
//! be found; and one key set's slot searched for another's secrets, which must show nothing.

use std::collections::HashSet;
use std::mem::MaybeUninit;

/// The paint a slot is given before each call.
pub const SLOT_PAINT: u8 = 0x5A;

/// [`window_units`] for widths 1 and 2: 16 bytes, and 16 two-byte units (32 bytes). Eight
/// two-byte units are too few for a small-σ matrix: measured with FrodoKEM's S^T as 16-bit
/// coefficients, one key set's success slot searched for another's S^T matched by chance in 4
/// to 6 of about 7,780 windows (FrodoKEM-976) and 198 to 233 of about 10,300 (FrodoKEM-1344);
/// at 16 units, none. The shortest copy of S^T that can be seen is therefore 32 bytes.
pub const WINDOW_UNITS_BY_WIDTH: [usize; 2] = [16, 16];

/// The units a window spans, for a unit of `width` bytes.
pub fn window_units(width: usize) -> usize {
    WINDOW_UNITS_BY_WIDTH[width - 1]
}

/// A secret to search for: its name, its bytes as they are held, the width of one unit in
/// bytes, whether it must have a searched window, and whether a success's slot must show it.
#[derive(Clone, Debug)]
pub struct Secret {
    pub name: String,
    pub bytes: Vec<u8>,
    pub width: usize,
    pub required: bool,
    pub held: bool,
}

impl Secret {
    /// A secret of `width`-byte units, neither required nor held.
    pub fn new(name: impl Into<String>, bytes: Vec<u8>, width: usize) -> Self {
        Secret { name: name.into(), bytes, width, required: false, held: false }
    }

    /// The secret, required to have a searched window.
    pub fn required(self) -> Self {
        Secret { required: true, ..self }
    }

    /// The secret, held by what a success returns, so that its slot must show it.
    pub fn held(self) -> Self {
        Secret { held: true, ..self }
    }
}

/// A slot for an `R`, on the heap, painted.
pub fn painted_slot<R>() -> Box<MaybeUninit<R>> {
    let mut slot = Box::<R>::new_uninit();
    repaint(&mut slot);
    slot
}

/// Paints `slot` again, whatever it holds; what it held is not dropped.
pub fn repaint<R>(slot: &mut MaybeUninit<R>) {
    // SAFETY: writes `size_of::<R>()` bytes into storage of that size that this function holds
    // a unique borrow of; the bytes are left uninitialised as an `R`, which a `MaybeUninit` may be.
    unsafe { core::ptr::write_bytes(slot.as_mut_ptr() as *mut u8, SLOT_PAINT, size_of::<R>()) };
}

/// Runs `f` and writes what it returns to `slot`: the call the slot is handed to.
#[inline(never)]
pub fn into_slot<R>(slot: &mut MaybeUninit<R>, f: impl FnOnce() -> R) {
    slot.write(f());
}

/// The bytes of `slot`, each read as it lies, padding and an unused payload included.
pub fn slot_bytes<R>(slot: &MaybeUninit<R>) -> Vec<u8> {
    let base = slot.as_ptr() as *const u8;
    (0..size_of::<R>())
        // SAFETY: what is relied on: the allocation is live (borrowed here) and
        // `size_of::<R>()` bytes long; every byte of it was written by `repaint` before the call,
        // so none was ever uninitialised memory; and each read is of a `u8`, volatile, so it is
        // not folded into a read of `R`. Rust's model still treats the bytes `R` leaves as
        // padding after the write as uninitialised, and Miri is expected to reject the read for
        // that reason: this tool stays outside any Miri run.
        .map(|i| unsafe { core::ptr::read_volatile(base.add(i)) })
        .collect()
}

/// Whether a window of `width`-byte units is searched: half of its units or more non-zero.
pub fn searched(window: &[u8], width: usize) -> bool {
    let nonzero = window.chunks_exact(width).filter(|u| u.iter().any(|&b| b != 0)).count();
    2 * nonzero >= window.len() / width
}

/// What the search found of one secret: its name, its marks, how many of its windows were
/// searched and skipped, and how many of the searched ones lie in the slot.
#[derive(Clone, Debug)]
pub struct Found {
    pub name: String,
    pub required: bool,
    pub held: bool,
    pub searched: usize,
    pub skipped: usize,
    pub found: usize,
}

/// For each secret, what [`Found`] says of it in `slot`.
pub fn search(slot: &[u8], secrets: &[Secret]) -> Vec<Found> {
    let mut lengths: Vec<usize> = secrets.iter().map(|s| window_units(s.width) * s.width).collect();
    lengths.sort();
    lengths.dedup();
    let windows: HashSet<&[u8]> = lengths
        .iter()
        .flat_map(|&len| slot.windows(len))
        .filter(|w| !w.iter().all(|&b| b == SLOT_PAINT) && !w.iter().all(|&b| b == 0))
        .collect();
    secrets
        .iter()
        .map(|s| {
            let len = window_units(s.width) * s.width;
            let mut f = Found {
                name: s.name.clone(),
                required: s.required,
                held: s.held,
                searched: 0,
                skipped: 0,
                found: 0,
            };
            let mut off = 0;
            while off + len <= s.bytes.len() {
                let w = &s.bytes[off..off + len];
                if searched(w, s.width) {
                    f.searched += 1;
                    f.found += usize::from(windows.contains(w));
                } else {
                    f.skipped += 1;
                }
                off += s.width;
            }
            f
        })
        .collect()
}

/// One line of what [`search`] found, for a report: `name found/searched (skipped n)` each,
/// a held secret marked `*`.
pub fn describe(found: &[Found]) -> String {
    found
        .iter()
        .map(|f| {
            let mark = if f.held { "*" } else { "" };
            format!("{}{mark} {}/{} (skipped {})", f.name, f.found, f.searched, f.skipped)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The secrets marked required with no searched window, if any: a line with one is no check.
fn unsearched_required(found: &[Found]) -> Result<(), String> {
    let missing: Vec<&str> =
        found.iter().filter(|f| f.required && f.searched == 0).map(|f| f.name.as_str()).collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("no window of the required {} is searched", missing.join(", ")))
    }
}

/// The criterion for a success, the positive control: every secret marked held lies in the
/// slot, each on its own. With none searched, a required secret unsearched, none held, or a held
/// one unseen, the check is blind and says so.
pub fn judge_success(found: &[Found]) -> Result<(), String> {
    if found.iter().map(|f| f.searched).sum::<usize>() == 0 {
        return Err("blind: no window of its secrets is searched".into());
    }
    unsearched_required(found).map_err(|e| format!("blind: {e}"))?;
    if found.iter().all(|f| !f.held) {
        return Err("blind: none of its secrets is marked held".into());
    }
    let unseen: Vec<&str> =
        found.iter().filter(|f| f.held && f.found == 0).map(|f| f.name.as_str()).collect();
    if !unseen.is_empty() {
        return Err(format!(
            "blind: {} not seen in the slot: {}",
            unseen.join(", "),
            describe(found)
        ));
    }
    Ok(())
}

/// The criterion for a refusal: no window of its secrets lies in the slot. With none searched,
/// or a required secret unsearched, it fails too, a line that can show nothing being no check.
pub fn judge_refusal(found: &[Found]) -> Result<(), String> {
    if found.iter().map(|f| f.searched).sum::<usize>() == 0 {
        return Err("no window of its secrets is searched".into());
    }
    unsearched_required(found)?;
    if found.iter().any(|f| f.found > 0) {
        return Err(format!("a secret lies in the slot: {}", describe(found)));
    }
    Ok(())
}
