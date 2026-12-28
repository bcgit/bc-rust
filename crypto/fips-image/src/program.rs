//! This program's file, its read-only segments where the loader mapped them, and, with
//! `--cfg bouncycastle_fips_integrity`, the slot the post-link tool writes.
//!
//! The only `unsafe` code of this crate is here, in four places: [`copy_mapped`] and
//! [`ProgramImage::bytes`], which read the program's own headers and segments where the loader
//! mapped them, and [`slot_value`] and [`test_marker_is_at`], the volatile reads of the slot and
//! of a test marker. (In the module boundary,
//! `bouncycastle-utils` has `unsafe` code too, in its `ct` and `secret` modules, and
//! `bouncycastle-symmetric`, in its `asm` module's `intrinsics` and `cpu` modules.) Compiled only
//! with that `cfg`, and in this crate's unit tests on Linux and Android, the targets that `cfg`
//! allows. It is also the only part of the crate that uses `std`: [`ProgramFile`] opens and
//! reads `/proc/self/exe`.
//!
//! Executables only: linked into a shared object (a `cdylib`, a JNI library, a Python extension,
//! an Android app's library), the slot and the headers found here are the object's and the file
//! read is the host program's, so the software integrity test cannot pass there.
//!
//! The gABI quotes are from the System V gABI, chapter 5, "Program Header", and its sections
//! "Base Address" and "Segment Permissions".

extern crate std;

use crate::{ImageError, Segment, Segments, layout_of, read_only_segments, table_of};
use core::ops::Range;

#[cfg(all(bouncycastle_fips_integrity, not(any(target_os = "linux", target_os = "android"))))]
compile_error!(
    "`--cfg bouncycastle_fips_integrity` (the FIPS 140-3 software integrity test) supports ELF \
     targets only (Linux, Android)"
);

// Defined by the linker at the ELF header. GNU ld defines it only when the header is in a loaded
// segment, and the link fails if it is not; lld defines it in every link. Declared as HEADER_LEN
// bytes, so that every read `copy_mapped` makes is within the object the pointer is to (the linker
// gives the symbol no size). Declared `mut`, though nothing here writes it, because an immutable
// `static` tells the compiler that none of those bytes ever changes, and that is not known: in a
// program linked with `-Wl,--omagic` the page is writable and its first HEADER_LEN bytes reach
// into the program's code and data.
#[allow(unsafe_code)]
unsafe extern "C" {
    static mut __ehdr_start: [u8; HEADER_LEN];
}

/// The most that [`ProgramImage::of_this_program`] reads as the program's headers, from file
/// offset 0: the smallest page size of the supported targets. A program whose program header
/// table ends later is refused.
const HEADER_LEN: usize = 4096;

/// The length of `e_ident`, which starts every ELF file and gives its class (`elf.h`).
const EI_NIDENT: usize = 16;

/// Copies bytes `range` of the program's mapped headers (`range.start` bytes after
/// `__ehdr_start`) into the same place in `copy`. `None`, and nothing read, if `range` is not
/// within [`HEADER_LEN`].
///
/// # Safety
/// Nothing may write those bytes of the program's image during the call. They are not known to
/// be on a read-only page, so the caller must name only bytes that no part of the program
/// writes: its ELF header and its program header table.
#[allow(unsafe_code)]
unsafe fn copy_mapped(copy: &mut [u8; HEADER_LEN], range: Range<usize>) -> Option<()> {
    let start = range.start;
    let dst = copy.get_mut(range)?;
    let src = (&raw const __ehdr_start).cast::<u8>();
    // SAFETY: in bounds -- `dst` is `start..start + dst.len()` of a HEADER_LEN array, so the read
    // is within the HEADER_LEN bytes `__ehdr_start` is declared as.
    //
    // Mapped and readable -- `__ehdr_start` is where file offset 0 of the program is in memory.
    // The headers are in the first page of the file, and the linkers' own layouts map that page:
    // the first PT_LOAD starts at file offset 0, or (lld with `-Wl,--omagic`) later in the same
    // page, and the loader maps whole pages from a page boundary of the file (gABI: "loadable
    // process segments must have congruent values for p_vaddr and p_offset, modulo the page
    // size"). The page, HEADER_LEN bytes or more, stays mapped for the life of the process. If
    // that segment lacks PF_R, or a linker script keeps the headers out of every segment, the
    // read faults and the program stops.
    //
    // Not written during the read: the caller's obligation. No reference to the mapped bytes is
    // formed; `dst` is a local array, which the mapping cannot overlap.
    unsafe { core::ptr::copy_nonoverlapping(src.add(start), dst.as_mut_ptr(), dst.len()) };
    Some(())
}

/// A copy of this program's ELF header and program header table, each at its file offset in an
/// otherwise zero buffer, for [`read_only_segments`], which reads nothing else.
fn mapped_headers() -> Result<[u8; HEADER_LEN], ImageError> {
    let mut copy = [0; HEADER_LEN];
    // The header is read in three steps, each naming only bytes that the step before showed to be
    // header or table, because the rest of the page may be the program's data (see the SAFETY
    // comments).
    //
    // SAFETY (all three calls): what is assumed is that no part of the program writes its own ELF
    // header or program header table: they are no object of the program, the linker places no
    // section in them, and the loader relocates sections, not headers. That holds whether or not
    // the page is writable, which cannot be known before the table has been read; a table that
    // then shows the header's segment to be writable is refused by `read_only_segments`
    // (`WritableHeaderSegment`), on this same copy, so nothing is concluded from headers that sat
    // in a writable segment, and one whose headers are in no segment at all has no
    // `header_vaddr`: both give `None`. The first call reads `e_ident`, which every ELF file starts with; the
    // second the rest of the ELF header, whose length `e_ident` gives; the third the table, where
    // the ELF header says it is. A header that names a table elsewhere than the linker put it is
    // a corrupted program, of which nothing can be promised.
    #[allow(unsafe_code)]
    unsafe {
        copy_mapped(&mut copy, 0..EI_NIDENT).ok_or(ImageError::Truncated)?;
        let ehdr_len = layout_of(&copy[..EI_NIDENT])?.ehdr_len;
        copy_mapped(&mut copy, EI_NIDENT..ehdr_len).ok_or(ImageError::Truncated)?;
        let table = table_of(&copy[..ehdr_len])?.range;
        copy_mapped(&mut copy, table).ok_or(ImageError::Truncated)?;
    }
    Ok(copy)
}

/// This program's file, open for reading from its first byte: `/proc/self/exe`. proc(5), Linux
/// man-pages 6.7, of `/proc/pid/exe`: "this file is a symbolic link containing the actual
/// pathname of the executed command. This symbolic link can be dereferenced normally;
/// attempting to open it will open the executable." Opening it opens the file that is running
/// and not the pathname: it still does once the pathname has been unlinked or another file
/// renamed over it (the kernel resolves the link to the file itself, which
/// `the_installed_program_runs_from_a_deleted_file` of `bouncycastle-fips`'s tests relies on).
/// The same page: "the contents of this symbolic link are not available if the main thread has
/// already terminated (typically by calling pthread_exit(3))", in which case the file cannot be
/// opened.
///
/// In a shared object this is the file of the program that loaded it, not the object's.
#[derive(Debug)]
pub struct ProgramFile(std::fs::File);

impl ProgramFile {
    /// Opens the file. `None` if `/proc/self/exe` cannot be opened, as where no `/proc` is
    /// mounted.
    pub fn open() -> Option<Self> {
        std::fs::File::open("/proc/self/exe").ok().map(Self)
    }

    /// Reads the next bytes of the file into the start of `buf` and returns how many: 0 at the
    /// end of the file, and only there unless `buf` is empty. `None` if the read fails.
    pub fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        loop {
            match std::io::Read::read(&mut self.0, buf) {
                Ok(n) => return Some(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
    }
}

/// This program's read-only `PT_LOAD` segments, where the loader mapped them. In a shared
/// object they are the object's (`__ehdr_start` is resolved at its link), which
/// [`ProgramFile`] does not read.
#[derive(Debug)]
pub struct ProgramImage {
    segments: Segments,
    /// The address the segments' `p_vaddr` are relative to: `__ehdr_start` less
    /// [`Segments::header_vaddr`], the load bias.
    bias: usize,
}

impl ProgramImage {
    /// Walks the program headers, from a copy of the ELF header and program header table the
    /// loader mapped. `None` if they cannot be parsed, do not end within the first 4096 bytes of
    /// the file, or have no segment at file offset 0, or if that segment, which holds them, is
    /// writable ([`ImageError::WritableHeaderSegment`]).
    pub fn of_this_program() -> Option<Self> {
        let segments = read_only_segments(&mapped_headers().ok()?).ok()?;
        let ehdr = (&raw const __ehdr_start).addr();
        let bias = ehdr.wrapping_sub(usize::try_from(segments.header_vaddr()?).ok()?);
        Some(Self { segments, bias })
    }

    /// The read-only segments, as their program headers give them.
    pub fn segments(&self) -> &Segments {
        &self.segments
    }

    /// `segment`'s bytes in memory: `p_filesz` bytes at the load bias plus `p_vaddr`. `None`
    /// unless `segment` is one of [`Self::segments`].
    ///
    /// The slice is valid for as long as the program leaves its read-only segments as the
    /// loader mapped them. A program that makes one writable and writes to it (`mprotect`) must
    /// not hold a slice from here while it does.
    pub fn bytes(&self, segment: &Segment) -> Option<&'static [u8]> {
        // Only this program's own segments are mapped where this reads; anything else might not
        // be mapped at all.
        if !self.segments.as_slice().contains(segment) {
            return None;
        }
        let addr = self.bias.wrapping_add(usize::try_from(segment.vaddr).ok()?);
        let len = usize::try_from(segment.filesz).ok().filter(|len| *len <= isize::MAX as usize)?;
        let ptr = core::ptr::with_exposed_provenance::<u8>(addr);
        // SAFETY: `segment` is a PT_LOAD of this program from its own program header table (just
        // checked), with PF_R and without PF_W (`read_only_segments` lists no other).
        //
        // Mapped and readable: the loader maps every PT_LOAD at the load bias plus its p_vaddr,
        // for the life of the process, with at least p_filesz bytes ("The file size may not be
        // larger than the memory size", gABI) and the access PF_R asks for. The bias is the one
        // the ELF header was mapped with, and is the same for every segment ("a single constant
        // value for any one executable or shared object in a given process", gABI). `len` is
        // at most `isize::MAX` (checked above), and the bytes do not wrap the address space,
        // being mapped.
        //
        // Provenance: the pointer is made from an address because no one object of the program
        // spans a segment. These bytes are the loader's mapping, in which the program's code and
        // immutable statics lie, and no pointer to any of those was exposed for this read. The
        // read relies only on the bytes being mapped and never written; that it has no pointer
        // to derive from is accepted, there being no other way for a program to read its image.
        //
        // Not written while the slice lives, which is for ever: this is assumed, on these
        // grounds. The linker puts only what the program does not write (code, constants, the
        // headers) in a segment without PF_W, so no object of the program that may be written
        // lies in these bytes; and gABI: "In no case, however, will a segment have write
        // permission unless it is specified explicitly", so a stray write faults. The header's
        // segment is
        // among these only because it has no PF_W: with `-Wl,--omagic` it does, and
        // `read_only_segments` refuses the program. What is not covered is a program that
        // changes its own read-only image while it runs (`mprotect` and a write, a debugger),
        // which would also make the value hashed here meaningless.
        #[allow(unsafe_code)]
        Some(unsafe { core::slice::from_raw_parts(ptr, len) })
    }

    /// The file offset of the slot, if it is in one of the read-only segments, as it must be.
    #[cfg(bouncycastle_fips_integrity)]
    pub fn slot_offset(&self) -> Option<u64> {
        let slot_vaddr = (&raw const SLOT).addr().wrapping_sub(self.bias);
        self.segments.file_offset_of(u64::try_from(slot_vaddr).ok()?)
    }
}

/// The slot: the magic the post-link tool finds it by, then the value it writes. All-zero as
/// compiled. `repr(C)` keeps the two fields in this order with nothing between them.
#[cfg(bouncycastle_fips_integrity)]
#[repr(C)]
struct Slot {
    magic: [u8; crate::SLOT_MAGIC_LEN],
    value: [u8; crate::VALUE_LEN],
}

// An immutable static with no interior mutability is placed in a read-only section, and so in a
// read-only PT_LOAD segment; the integrity test fails if it is not in one of the hashed segments.
// `slot_value` and `slot_offset` read it and take its address, so it is in every program that can
// run the integrity test; `#[used]` keeps it in one that cannot only where the attribute reaches
// the linker, which it does not under rustc 1.88.
#[cfg(bouncycastle_fips_integrity)]
#[used]
static SLOT: Slot = Slot { magic: crate::SLOT_MAGIC, value: [0; crate::VALUE_LEN] };

/// The value in the slot, as the file holds it: all-zero until the post-link tool has written it.
#[cfg(bouncycastle_fips_integrity)]
pub fn slot_value() -> [u8; crate::VALUE_LEN] {
    // SAFETY: the pointer comes from a reference to a field of a `static`, so it is non-null,
    // aligned (a byte array has alignment 1) and points to initialised memory that lives for the
    // whole program and is never written through Rust. The read is volatile because the compiler
    // knows the static's initialiser and would otherwise fold the read, and the comparison with
    // it, to the all-zero constant; the post-link tool changes the bytes behind its back.
    #[allow(unsafe_code)]
    unsafe {
        core::ptr::read_volatile(&raw const SLOT.value)
    }
}

/// Whether the bytes at `marker`, read from the program as it is mapped, are
/// [`TEST_MARKER`](crate::TEST_MARKER). The integrity test calls this on its own copy, so a
/// program that can run the test holds the marker whatever the compiler and the linker do with
/// a static that nothing else reads.
#[cfg(bouncycastle_fips_integrity)]
pub fn test_marker_is_at(marker: &'static [u8; crate::SLOT_MAGIC_LEN]) -> bool {
    // SAFETY: the pointer comes from a `&'static` reference, so it is non-null, aligned and
    // points to initialised memory that lives for the whole program. The read is volatile so
    // that it is a read of those bytes, which a read the compiler could fold to a static's
    // initialiser would not be, and the static could then be left out of the program.
    #[allow(unsafe_code)]
    let read = unsafe { core::ptr::read_volatile(core::ptr::from_ref(marker)) };
    // By its tag, as `find_test_marker` knows it: a comparison with the constant would put a
    // second marker in the program.
    crate::magic_tag(&read) == crate::TEST_MARKER_TAG
}

// The walk against the file: the same segments, and the same bytes, from memory and from
// /proc/self/exe. A unit test, as the walk is compiled outside the `cfg` only for it. Linux and
// Android only, as the module itself is in a test build (see the `mod program` gate in `lib.rs`).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileWalk, SLOT_LEN, SLOT_MAGIC_LEN, file_bytes};

    #[test]
    fn memory_matches_the_file() {
        let file = std::fs::read("/proc/self/exe").unwrap();
        let image = ProgramImage::of_this_program().expect("the program's headers parse");
        assert_eq!(image.segments(), &read_only_segments(&file).unwrap());
        // The code is covered: a function of this program lies in one of the segments, which
        // is the header's own where the linker gives the program one read-only segment.
        let function: fn() -> Option<ProgramImage> = ProgramImage::of_this_program;
        let code = (function as usize).wrapping_sub(image.bias);
        assert!(image.segments().file_offset_of(code as u64).is_some());
        for s in image.segments().as_slice() {
            assert!(image.bytes(s).unwrap() == file_bytes(&file, s).unwrap(), "{s:?}");
        }
        // A segment that is not one of the program's is not read.
        let mut other = image.segments().as_slice()[0];
        other.filesz += 1;
        assert_eq!(image.bytes(&other), None);
    }

    /// The whole of this program's file through [`ProgramFile`], `len` bytes at a time.
    fn read_in_pieces(len: usize) -> std::vec::Vec<std::vec::Vec<u8>> {
        let mut file = ProgramFile::open().expect("/proc is mounted");
        let mut pieces = std::vec::Vec::new();
        loop {
            let mut buf = std::vec![0u8; len];
            let n = file.read(&mut buf).expect("the file can be read");
            if n == 0 {
                return pieces;
            }
            buf.truncate(n);
            pieces.push(buf);
        }
    }

    #[test]
    fn the_program_file_is_the_running_file_from_its_first_byte_to_its_last() {
        let file = std::fs::read("/proc/self/exe").unwrap();
        for len in [4096, 1 << 20] {
            let pieces = read_in_pieces(len);
            // A short read is a read of at least one byte, and 0 is the end alone.
            assert!(pieces.iter().all(|p| !p.is_empty()));
            assert!(pieces.concat() == file, "{len}");
        }
        // An empty buffer reads nothing and is not the end.
        let mut program = ProgramFile::open().unwrap();
        assert_eq!(program.read(&mut []), Some(0));
        let mut first = [0u8; 4];
        assert_eq!(program.read(&mut first), Some(4));
        assert_eq!(&first, b"\x7fELF");
    }

    // What the integrity test does, short of the HMAC: this program's file, read in pieces,
    // walked against this program's mapped segments. The slot is a stand-in at the end of the
    // first segment, as this test binary has none without the `cfg`, and only its offset matters
    // to the walk.
    #[test]
    fn the_walk_of_the_file_against_the_mapped_segments_passes_and_covers_the_file() {
        let file = std::fs::read("/proc/self/exe").unwrap();
        let image = ProgramImage::of_this_program().unwrap();
        let first = image.segments().as_slice()[0];
        let slot = first.offset + first.filesz - SLOT_LEN as u64;

        let mut walk = FileWalk::new(image.segments(), slot).unwrap();
        let mut hashed = std::vec::Vec::new();
        for piece in read_in_pieces(4096) {
            walk.feed(&piece, |s| image.bytes(s), |b| hashed.extend_from_slice(b)).unwrap();
        }
        walk.finish().unwrap();
        let slot = slot as usize;
        assert!(hashed == [&file[..slot + SLOT_MAGIC_LEN], &file[slot + SLOT_LEN..]].concat());
        // The writable segments are in the file, and so among the hashed bytes.
        assert!(file.len() > image.segments().as_slice().iter().map(|s| s.filesz as usize).sum());
    }

    #[cfg(bouncycastle_fips_integrity)]
    #[test]
    fn the_slot_is_found_and_empty() {
        use crate::{SLOT_MAGIC_LEN, VALUE_LEN};
        let file = std::fs::read("/proc/self/exe").unwrap();
        let image = ProgramImage::of_this_program().unwrap();
        let slot = usize::try_from(image.slot_offset().expect("the slot is read-only")).unwrap();
        assert_eq!(crate::find_slot(&file), Ok(slot as u64));
        assert_eq!(file[slot + SLOT_MAGIC_LEN..slot + SLOT_MAGIC_LEN + VALUE_LEN], [0; VALUE_LEN]);
        assert_eq!(slot_value(), [0; VALUE_LEN]);
        // This crate alone is the slot without the test: there is no marker for a tool to find.
        assert_eq!(crate::find_test_marker(&file), Err(crate::ImageError::NoTestMarker));
    }
}
