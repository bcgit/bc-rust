//! The one word below a stack wipe's array that a stack check excepts from its zero criterion, on
//! x86-64 only, and the rule that decides it, defined once here. `frodokem_stack_harness` and
//! `stack_wipe_harness`, which checks the wipe itself, include this file as their `slot` module.
//!
//! `wipe_frame` in `bouncycastle_utils::stack_wipe` zeroes its array through calls (`memset`,
//! `memcpy`), all made at one stack pointer, at or 8 bytes below the array's lowest byte; each
//! `call` stores its return address in the 8 bytes below that stack pointer, and the last one's
//! stays. On aarch64 `bl` leaves it in the link register and nothing stays. No safe form of the
//! wipe avoids the calls: a large zeroed local is lowered to `memset`, a volatile write of a row
//! to `memcpy`.
//!
//! The rule. The word is excepted only if:
//!
//! 1. the target is x86-64;
//! 2. on a painted capture, below the boundary (the lowest byte of the wipe's zero run, taken up
//!    to the next 8-byte boundary, since an address's zero high bytes join the run and the array
//!    is 8-byte aligned), everything in the 16 bytes that is neither zero nor the paint lies in one
//!    address-aligned word, at 8 or 16 bytes below the boundary, and anything between that word
//!    and the boundary is exactly the paint;
//! 3. its value lies in an executable mapping of the program's own file (`/proc/self/maps`), and
//!    the bytes of the file just before it, read through that mapping's offset, are a call (`e8`
//!    rel32, `ff 15` disp32, `ff d0`-`d7`, `41 ff d0`-`d7`): it is a return address into this
//!    program's code;
//! 4. each tool counts the lines so excepted and fails if any is excepted off x86-64. On x86-64
//!    a line has the word only when its wipe makes a call (an array the compiler zeroes through
//!    `memset` or `memcpy`, which it does for all but the smallest); which wipes do is the
//!    compiler's, so a tool reports the count rather than fixing it, and rule 3 is how it knows
//!    the word is a call's. A tool that runs each line over several key sets also requires the
//!    word at the same offset with the same value with every key set of the line. A tool that
//!    holds the count to its sized lines requires the word only of the larger wipes, since a
//!    smaller wipe may zero its array without a call or leave the word inside the tool's top
//!    slice, which is not judged.
//!
//! Anything that cannot be read fails closed, the word then staying a violation: no readable
//! `/proc/self/maps` or `/proc/self/exe`, a value outside the program's own executable mappings,
//! a mapping whose inode is not the file read, bytes before it that are not a call.
//! A program whose path contains whitespace is not handled: its mapping's path is not parsed
//! whole, matches nothing, and the word fails closed.
//!
//! The mapping is tied to the file read by its canonical path and its inode, not its device: an
//! inode under the program's canonical path stands in for the file. Inodes repeat across file
//! systems, so this assumes no other file system mounts a different file at that path with the
//! same inode. The device cannot be compared, because `stat` and `/proc/self/maps` report
//! different devices for one file on overlay-like file systems and Docker bind mounts.
//!
//! What it proves: that the word is a return address into this program's code that does not vary
//! with the key. What it does not: that it is the wipe routine's own. That suffices. A return
//! address into the program's code is public, whichever function it points into; a secret could
//! enter the word only by making it vary with the key, which the rule refuses across the line's
//! key sets and the comparison of the key sets' captures refuses as well, since the comparison
//! still covers the word; and a wipe too short to reach what the operation left is the depth
//! check's to catch, not this rule's.
//!
//! What it does not detect: an earlier call's return address, the same with every key, lying in
//! the place the wipe's own would, while the wipe's own lies elsewhere. That limits itself: the
//! wipe's own word, wherever it then lies below the top slice, is neither zero nor the paint and
//! is not excepted, so the line fails.
//!
//! The call is checked in the bytes immediately before the value alone (5 for `e8`, 6 for
//! `ff 15`, 2 or 3 for a call through a register); no function is scanned.

/// Where the excepted word lies and what it holds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Slot {
    /// Its index in the capture.
    pub word: usize,
    /// How many bytes below the boundary it starts: 8 or 16.
    pub below: usize,
    pub value: u64,
}

/// The program's own executable mappings, as (start, end, file offset), and its file's bytes, or
/// why they cannot be read.
pub type OwnText = Result<(Vec<(u64, u64, u64)>, Vec<u8>), String>;

/// The program's [`OwnText`] from `/proc/self/maps` and `/proc/self/exe`, read once. Nothing
/// here can be pointed elsewhere; a control that needs other sources passes them to
/// [`read_own_text`] and [`slot_in`] itself.
fn own_text() -> &'static OwnText {
    static TEXT: std::sync::OnceLock<OwnText> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| read_own_text("/proc/self/maps", "/proc/self/exe"))
}

/// [`OwnText`] from the mappings file `maps` and the program file `exe_file`. A mapping counts
/// only if its path is the program's own and its inode is that of the file opened here, whose
/// bytes are read from the same handle, so the bytes checked are the bytes mapped. The device is
/// not compared: on overlay-like file systems and Docker bind mounts, `stat` and
/// `/proc/self/maps` report different devices for the same file.
pub fn read_own_text(maps: &str, exe_file: &str) -> OwnText {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("the program's path: {e}"))?;
    let maps = std::fs::read_to_string(maps).map_err(|e| format!("the mappings: {e}"))?;
    let mut opened =
        std::fs::File::open(exe_file).map_err(|e| format!("the program's file: {e}"))?;
    let meta = opened.metadata().map_err(|e| format!("the program's file: {e}"))?;
    let mut file = Vec::new();
    opened.read_to_end(&mut file).map_err(|e| format!("the program's file: {e}"))?;
    let mut text = Vec::new();
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let (Some(range), Some(perms), Some(offset), Some(_device), Some(inode), Some(path)) =
            (f.next(), f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let Some((lo, hi)) = range.split_once('-') else { continue };
        let parsed = (
            u64::from_str_radix(lo, 16),
            u64::from_str_radix(hi, 16),
            u64::from_str_radix(offset, 16),
            inode.parse::<u64>(),
        );
        if let (Ok(lo), Ok(hi), Ok(offset), Ok(inode)) = parsed
            && perms.contains('x')
            && inode == meta.ino()
            && std::fs::canonicalize(path).is_ok_and(|p| p == exe)
        {
            text.push((lo, hi, offset));
        }
    }
    if text.is_empty() {
        return Err("no executable mapping of the program's own file".into());
    }
    Ok((text, file))
}

/// Whether `value` is a return address into the program's own code (rule 3).
pub fn is_return_address(value: u64) -> Result<(), String> {
    is_return_address_in(own_text(), value)
}

/// [`is_return_address`] against `own`, read by the caller.
pub fn is_return_address_in(own: &OwnText, value: u64) -> Result<(), String> {
    let (text, file) = own.as_ref().map_err(Clone::clone)?;
    let (lo, _, offset) = text
        .iter()
        .find(|(lo, hi, _)| (*lo..*hi).contains(&value))
        .ok_or_else(|| format!("{value:#x} is not in the program's own code"))?;
    let at = offset.checked_add(value - lo).ok_or("the value's file offset overflows")? as usize;
    // The bytes before the value, inside the selected mapping as well as the file.
    let before = |n: usize| {
        value
            .checked_sub(n as u64)
            .filter(|start| start >= lo)
            .and(at.checked_sub(n))
            .and_then(|s| file.get(s..at))
    };
    let call = matches!(before(5), Some([0xe8, ..]))
        || matches!(before(6), Some([0xff, 0x15, ..]))
        || matches!(before(2), Some([0xff, m]) if m & 0xf8 == 0xd0)
        || matches!(before(3), Some([0x41, 0xff, m]) if m & 0xf8 == 0xd0);
    if call { Ok(()) } else { Err(format!("the bytes before {value:#x} are not a call")) }
}

/// Whether a byte below the boundary is marked: written, neither zero nor the paint (rule 2).
pub fn marked(byte: u8, paint: u8) -> bool {
    byte != 0 && byte != paint
}

/// The rule over `buf`, a painted capture lowest address first whose indices have their
/// addresses' alignment, with `run_low` the index of the wipe's zero run's lowest byte and
/// `paint` the paint (rules 1 to 3). Returns the slot, or why there is none to except.
pub fn slot(buf: &[u8], run_low: usize, paint: u8) -> Result<Slot, String> {
    slot_in(own_text(), buf, run_low, paint)
}

/// [`slot`] against `own`, read by the caller.
pub fn slot_in(own: &OwnText, buf: &[u8], run_low: usize, paint: u8) -> Result<Slot, String> {
    if !cfg!(target_arch = "x86_64") {
        return Err("not x86-64".into());
    }
    let boundary = (run_low + 7) & !7;
    let lo = boundary.checked_sub(16).ok_or("the boundary is at the capture's bottom")?;
    let marked: Vec<usize> = (lo..boundary).filter(|&k| marked(buf[k], paint)).collect();
    let word = marked.first().ok_or("nothing below the boundary")? & !7;
    if marked.last().copied().unwrap_or(0) >= word + 8 {
        return Err("more than one word below the boundary".into());
    }
    if !(word + 8..boundary).all(|k| buf[k] == paint) {
        return Err("something other than the paint between the word and the boundary".into());
    }
    let value = u64::from_le_bytes(buf[word..word + 8].try_into().unwrap());
    is_return_address_in(own, value)?;
    Ok(Slot { word, below: boundary - word, value })
}
