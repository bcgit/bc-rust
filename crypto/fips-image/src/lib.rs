//! The program file that the FIPS 140-3 software integrity test of bc-rust hashes, and the
//! format it shares with the post-link tool that writes the expected value.
//!
//! The software integrity test (ISO/IEC 19790:2012 Section 7.10.2.2) runs in
//! `bouncycastle-digest`, before the first service of the module, when the program is built with
//! `--cfg bouncycastle_fips_integrity`. It HMACs the program's own file, whole, and compares the
//! result with a value in a slot compiled into the program; and it compares every read-only
//! segment the loader mapped with the same bytes of the file, so that the code that runs is the
//! code that was hashed. Nothing at build time can know the value, so a post-link tool
//! (`bouncycastle-fips`'s example `install_integrity_hmac`) computes it over the finished ELF
//! file and writes it into the slot. This crate holds what both sides need: which bytes are hashed
//! ([`for_each_hashed_range`], and [`FileWalk`] for a file read in pieces), where the slot is
//! ([`find_slot`]), and, with that `cfg`, the slot itself, this program's file and its read-only
//! segments where the loader mapped them (`ProgramFile` and `ProgramImage`, which are exported
//! only with it). The HMAC is `bouncycastle-digest`'s (`bouncycastle_digest::integrity`).
//!
//! # The format
//!
//! **A contract with the post-link tool: the slot magic, the slot layout, the key and the hashed
//! bytes must not change without changing the tool, and a published release fixes them.** This
//! is the second format; the last byte of each magic is its number. The first hashed the
//! read-only segments only, so a tool of the first format finds no slot in a program of the
//! second, and writes nothing.
//!
//! * **The slot** is [`SLOT_LEN`] bytes: [`SLOT_MAGIC`], then the [`VALUE_LEN`]-byte value, in a
//!   read-only segment. The tool finds it by its magic ([`find_slot`]), not by a symbol, so it
//!   survives a `strip`. An all-zero value means the tool never ran, and the test fails. The
//!   magic's 16 bytes must occur nowhere else in the file, debug information included:
//!   [`find_slot`] itself does not contain them, and a program must not copy [`SLOT_MAGIC`] into
//!   data of its own.
//! * **The test marker** is [`TEST_MARKER`], 16 bytes in a read-only segment, compiled in by
//!   `bouncycastle-digest` beside the integrity test itself and nowhere else. The slot is this
//!   crate's and the test is not, so a program can have a slot and no test (see Security
//!   Considerations). The installer looks for the marker ([`find_test_marker`]) and refuses
//!   to write a value into a program without it.
//! * **The hashed bytes** are every byte of the file, from the first to the last, except the
//!   value's [`VALUE_LEN`] bytes in the slot (the slot's magic is hashed): the ELF header,
//!   every segment whether the loader writes to it or not (`.data.rel.ro`, `.got`, `.init_array`, `.dynamic`, `.data`), and what is in no segment
//!   (section headers, symbols, debug information).
//! * **The value** is HMAC-SHA-512, keyed with [`KEY`], of the bytes before the value followed
//!   by the bytes after it, with nothing between them.
//! * **What the file must be**, or no value is computed for it and its test fails: an ELF file
//!   that [`read_only_segments`] accepts, 32- or 64-bit, of either byte order, with the slot
//!   wholly inside one `PT_LOAD` segment that is not writable (no `PF_W`), and with the file
//!   bytes (`p_offset`, `p_filesz`) of every such segment inside the file. The segment that holds
//!   the ELF header (the first `PT_LOAD` at file offset 0) must be one of them: a file where it
//!   is writable is refused ([`ImageError::WritableHeaderSegment`]).
//!
//! The tool must run after anything that changes the file and before any code signing that
//! rewrites it. That includes `strip`, which removes hashed bytes.
//!
//! # The running program
//!
//! The file is the one `/proc/self/exe` names, which is the file the kernel is running, not
//! whatever now has its path: a program whose file was deleted or renamed over still reads its
//! own. The test reads it once, in pieces, through a [`FileWalk`], which hands the HMAC every
//! byte but the slot's value and compares each read-only segment's bytes in the file with the same
//! segment in memory, where a non-writable segment is mapped from the file unchanged. A writable
//! segment cannot be compared: the loader relocates it and the program writes it, which is why
//! the value is computed over the file and not over memory.
//!
//! So the test needs `std` and a mounted `/proc`. Where `/proc/self/exe` cannot be opened or is
//! not this program (no `/proc` in a `chroot` or a sandbox; a program started as an argument of
//! the dynamic loader, `ld.so ./program`, where it names the loader), the test fails and the
//! module offers no service.
//!
//! # Usage Examples
//!
//! The hashed bytes of an ELF file whose slot the tool found:
//!
//! ```no_run
//! use bouncycastle_fips_image::{find_slot, for_each_hashed_range};
//!
//! let file = std::fs::read("target/release/my-program").unwrap();
//! let slot = find_slot(&file).expect("one integrity slot");
//! let mut hashed = 0;
//! for_each_hashed_range(&file, slot, |range| {
//!     hashed += range.len(); // an HMAC's `do_update(range)`
//! })
//! .expect("an ELF file with the slot in a read-only segment");
//! assert_eq!(hashed, file.len() - bouncycastle_fips_image::VALUE_LEN);
//! ```
//!
//! # Memory Usage
//!
//! [`Segments`] is about 400 bytes on the stack. With `--cfg bouncycastle_fips_integrity`,
//! `ProgramImage::of_this_program` also holds a 4096-byte copy of the program's ELF header and
//! program header table on the stack while it parses them. The file is not held in memory: the
//! caller of `ProgramFile::read` supplies the buffer (`bouncycastle-digest` reads 4096 bytes at
//! a time), and the mapped segments are read where they lie.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **The value is not a secret, and the key is public.** The test detects corruption and casual
//!   tampering of the program file. Anyone who can rewrite the file can rewrite the slot as well.
//! * **What is compared in memory is the read-only segments only.** The writable segments are
//!   covered as the file holds them, not as they are in memory when the test runs: a change made
//!   to them in the running process (by the loader, by a preloaded library, by the program) is
//!   not seen. Neither is the dynamic loader itself, nor any shared library the program loads:
//!   the test covers the program's file and nothing else.
//! * **The test fails on what it cannot read back or finds changed.** A file without read
//!   permission (mode `0111`) cannot be opened. A software breakpoint in the program's code
//!   when the test runs, or anything else that patches the mapped code, differs from the file.
//! * **The test trusts `/proc/self/exe` to name the file that is running.** That is the
//!   kernel's statement. A process that can replace `/proc` for the program (a mount namespace
//!   of its own making) can show it another file, but the read-only segments in memory must
//!   then still equal that file's.
//! * **A slot is not a test.** This crate provides the slot and the walk; only
//!   `bouncycastle-digest` built with its `fips` feature runs the comparison. A program built
//!   with the `cfg` that has this crate and not that feature (it names this crate itself, and no
//!   `bouncycastle-fips`) has a slot that nothing reads, whatever is written into it. Such a
//!   program has no [`TEST_MARKER`]: [`find_test_marker`] tells the two apart, and an installer
//!   must refuse a program it fails on. The build cannot refuse the combination: a build
//!   script's copy of `bouncycastle-digest` is built without `fips`, and sees the `cfg`
//!   whenever `RUSTFLAGS` reaches host builds.
//! * **This crate has `unsafe` code**: `ProgramImage` reads the program's own headers and
//!   segments where the loader mapped them, and the slot and a test marker with volatile reads. It is compiled
//!   only with `--cfg bouncycastle_fips_integrity` (and in this crate's own unit tests, which are
//!   built and run on Linux and Android only). Two other crates in the module boundary have
//!   `unsafe` code: `bouncycastle-utils`, in its `ct` and `secret` modules (the constant-time
//!   barriers and the zeroising writes), and `bouncycastle-symmetric`, in the `intrinsics` and
//!   `cpu` modules of its private `asm` module (the AES and carry-less multiply instructions).
//!   Every other module of those two, and every other crate of the module, forbids it.

#![no_std]
#![forbid(missing_docs)]
// The only `unsafe` of this crate is in `program`, which allows it item by item.
#![deny(unsafe_code)]

// Not `no_std` with the `cfg`: `program` reads the program's file with `std`. Its unit tests read
// this program's own image through `__ehdr_start` and `/proc/self/exe`, so
// they are built only on the targets `program`'s `compile_error!` allows for the `cfg`: on other
// targets the link fails on the undefined `__ehdr_start`.
#[cfg(any(
    all(test, any(target_os = "linux", target_os = "android")),
    bouncycastle_fips_integrity
))]
mod program;

#[cfg(bouncycastle_fips_integrity)]
pub use program::{ProgramFile, ProgramImage, slot_value, test_marker_is_at};

/// The first 16 bytes of the slot, by which the post-link tool finds it in the file. The last
/// byte is the number of the format: 2, the whole file.
pub const SLOT_MAGIC: [u8; 16] = *b"BC-RUST FIPS HM\x02";

/// The length of the HMAC-SHA-512 value in the slot.
pub const VALUE_LEN: usize = 64;

/// The length of [`SLOT_MAGIC`], and so the offset of the value in the slot. Code that only needs
/// the length uses this rather than `SLOT_MAGIC.len()`, which in an unoptimised build puts a copy
/// of the magic's bytes into the program.
pub const SLOT_MAGIC_LEN: usize = SLOT_MAGIC.len();

/// The length of the slot: [`SLOT_MAGIC`] then the value.
pub const SLOT_LEN: usize = SLOT_MAGIC_LEN + VALUE_LEN;

/// The 16 bytes that mark a program as holding the software integrity test, and not only the
/// slot. `bouncycastle-digest` compiles them in, once, in the module that holds the test (its
/// `fips` feature and `--cfg bouncycastle_fips_integrity`); nothing else may. Found with
/// [`find_test_marker`].
pub const TEST_MARKER: [u8; 16] = *b"BC-RUST FIPS IT\x01";

/// The HMAC key: a public string, the one the module's source HMACs are keyed with too.
pub const KEY: &[u8; 41] = b"Legion of the Bouncy Castle FIPS Rust API";

/// The most read-only `PT_LOAD` segments a file may have. Linkers emit one to four.
pub const MAX_SEGMENTS: usize = 16;

/// Why an image could not be read or hashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImageError {
    /// The bytes do not start with the ELF magic.
    NotElf,
    /// An ELF class or byte order other than 32/64-bit and little/big-endian, a program header
    /// table entry smaller than the class's `Phdr`, or more than 65534 program headers
    /// (`PN_XNUM`).
    Unsupported,
    /// A header, the program header table, or a segment's bytes reach past the end of the bytes
    /// given, or a segment's file range overflows; or what is given as a segment's bytes in
    /// memory is not `p_filesz` bytes.
    Truncated,
    /// More than [`MAX_SEGMENTS`] read-only `PT_LOAD` segments.
    TooManySegments,
    /// A read-only `PT_LOAD` segment that is not readable (no `PF_R`), which the program could
    /// not hash at startup.
    UnreadableSegment,
    /// No [`SLOT_MAGIC`] in the file.
    NoSlot,
    /// More than one [`SLOT_MAGIC`] in the file.
    MultipleSlots,
    /// No [`TEST_MARKER`] in the file: the program was not built with the software integrity
    /// test, whether or not it has a slot.
    NoTestMarker,
    /// More than one [`TEST_MARKER`] in the file.
    MultipleTestMarkers,
    /// The slot is not wholly inside one read-only `PT_LOAD` segment.
    SlotOutsideSegments,
    /// A read-only `PT_LOAD` segment in memory differs from its bytes in the file.
    MappedSegmentDiffers,
    /// The segment that holds the ELF header, the first `PT_LOAD` at file offset 0, is writable
    /// (`PF_W`), as in a file linked with `-Wl,--omagic`. The headers would be outside the hashed
    /// ranges, and the running program would have to read them from a writable page.
    WritableHeaderSegment,
}

/// One read-only `PT_LOAD` segment: its program header's `p_offset`, `p_vaddr` and `p_filesz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Segment {
    /// Where its bytes start in the file.
    pub offset: u64,
    /// Where its bytes start in memory, before the load bias.
    pub vaddr: u64,
    /// How many bytes it has in the file.
    pub filesz: u64,
}

/// The read-only `PT_LOAD` segments of an ELF file, in ascending file offset, from
/// [`read_only_segments`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segments {
    list: [Segment; MAX_SEGMENTS],
    len: usize,
    header_vaddr: Option<u64>,
}

impl Segments {
    /// The segments, in ascending file offset.
    pub fn as_slice(&self) -> &[Segment] {
        &self.list[..self.len]
    }

    /// The `p_vaddr` of the first `PT_LOAD` segment that starts at file offset 0 and so holds the
    /// ELF header; `None` if there is none. That segment is never writable
    /// ([`read_only_segments`] refuses a file where it is), so it is the first of
    /// [`Self::as_slice`].
    pub fn header_vaddr(&self) -> Option<u64> {
        self.header_vaddr
    }

    /// The file offset of the byte at `vaddr`, if one of the segments holds it.
    pub fn file_offset_of(&self, vaddr: u64) -> Option<u64> {
        self.as_slice()
            .iter()
            .find(|s| s.vaddr <= vaddr && vaddr - s.vaddr < s.filesz)
            .map(|s| s.offset + (vaddr - s.vaddr))
    }

    /// Inserts `segment` after every segment with a file offset at or below its own.
    fn insert(&mut self, segment: Segment) -> Result<(), ImageError> {
        if self.len == MAX_SEGMENTS {
            return Err(ImageError::TooManySegments);
        }
        let at = self.as_slice().iter().take_while(|s| s.offset <= segment.offset).count();
        self.list.copy_within(at..self.len, at + 1);
        self.list[at] = segment;
        self.len += 1;
        Ok(())
    }
}

/// Where the fields this crate reads sit in one ELF class. Offsets from `/usr/include/elf.h`
/// (`Elf32_Ehdr`, `Elf64_Ehdr`, `Elf32_Phdr`, `Elf64_Phdr`), checked against the System V gABI
/// chapters "ELF Header" and "Program Header".
struct Layout {
    /// `sizeof(ElfN_Ehdr)`.
    ehdr_len: usize,
    /// `e_phoff` and its width.
    e_phoff: (usize, usize),
    e_phentsize: usize,
    e_phnum: usize,
    /// `sizeof(ElfN_Phdr)`.
    phdr_len: usize,
    p_flags: usize,
    /// `p_offset`, `p_vaddr` and `p_filesz` are each this wide.
    p_word: usize,
    p_offset: usize,
    p_vaddr: usize,
    p_filesz: usize,
}

const ELF32: Layout = Layout {
    ehdr_len: 52,
    e_phoff: (0x1c, 4),
    e_phentsize: 0x2a,
    e_phnum: 0x2c,
    phdr_len: 32,
    p_flags: 24,
    p_word: 4,
    p_offset: 4,
    p_vaddr: 8,
    p_filesz: 16,
};

const ELF64: Layout = Layout {
    ehdr_len: 64,
    e_phoff: (0x20, 8),
    e_phentsize: 0x36,
    e_phnum: 0x38,
    phdr_len: 56,
    p_flags: 4,
    p_word: 8,
    p_offset: 8,
    p_vaddr: 16,
    p_filesz: 32,
};

/// `e_ident[EI_CLASS]` and `e_ident[EI_DATA]` values (`elf.h`).
const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
/// `p_type` and `p_flags` values (`elf.h`).
const PT_LOAD: u64 = 1;
const PF_W: u64 = 1 << 1;
const PF_R: u64 = 1 << 2;
/// The `e_phnum` that means the real count is elsewhere (`elf.h`), which this crate refuses.
const PN_XNUM: u64 = 0xffff;

/// The `width`-byte unsigned field at `at`, or `None` if it is not all inside `bytes`.
fn field(bytes: &[u8], at: usize, width: usize, big_endian: bool) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(width)?)?;
    let mut value = 0u64;
    for i in 0..width {
        let byte = if big_endian { raw[i] } else { raw[width - 1 - i] };
        value = (value << 8) | u64::from(byte);
    }
    Some(value)
}

/// The field layout of the ELF class that `e_ident`, the first 16 bytes of an ELF file
/// (`EI_NIDENT`), names. Reads no byte past `e_ident`.
///
/// # Errors
/// [`ImageError::NotElf`], and [`ImageError::Unsupported`] for a class this crate does not read.
fn layout_of(e_ident: &[u8]) -> Result<&'static Layout, ImageError> {
    if !e_ident.starts_with(b"\x7fELF") {
        return Err(ImageError::NotElf);
    }
    match e_ident.get(EI_CLASS) {
        Some(&ELFCLASS32) => Ok(&ELF32),
        Some(&ELFCLASS64) => Ok(&ELF64),
        _ => Err(ImageError::Unsupported),
    }
}

/// What an ELF header says of its program header table.
struct Table {
    layout: &'static Layout,
    big_endian: bool,
    /// `e_phentsize`, at least the class's `sizeof(ElfN_Phdr)`.
    phentsize: usize,
    /// Where the table is in the file: `e_phoff`, then `e_phnum` entries. Not checked against
    /// the length of any buffer.
    range: core::ops::Range<usize>,
}

/// Reads the ELF header at the start of `ehdr`: the class's `ehdr_len` bytes ([`layout_of`]),
/// and no byte past them.
///
/// # Errors
/// Those of [`layout_of`]; [`ImageError::Unsupported`] also for the byte order, `e_phentsize`
/// and `PN_XNUM`; [`ImageError::Truncated`] if `ehdr` is too short or the table's end overflows.
fn table_of(ehdr: &[u8]) -> Result<Table, ImageError> {
    let layout = layout_of(ehdr)?;
    let big_endian = match ehdr.get(EI_DATA) {
        Some(&ELFDATA2LSB) => false,
        Some(&ELFDATA2MSB) => true,
        _ => return Err(ImageError::Unsupported),
    };
    let ehdr = ehdr.get(..layout.ehdr_len).ok_or(ImageError::Truncated)?;
    let read =
        |at: usize, width: usize| field(ehdr, at, width, big_endian).ok_or(ImageError::Truncated);
    let to_usize = |v: u64| usize::try_from(v).map_err(|_| ImageError::Truncated);

    let phoff = to_usize(read(layout.e_phoff.0, layout.e_phoff.1)?)?;
    let phentsize = to_usize(read(layout.e_phentsize, 2)?)?;
    let phnum = read(layout.e_phnum, 2)?;
    if phentsize < layout.phdr_len || phnum == PN_XNUM {
        return Err(ImageError::Unsupported);
    }
    // At most 0xffff * 0xfffe, which fits any usize of 32 bits or more.
    let table_len = phentsize * to_usize(phnum)?;
    let end = phoff.checked_add(table_len).ok_or(ImageError::Truncated)?;
    Ok(Table { layout, big_endian, phentsize, range: phoff..end })
}

/// The read-only `PT_LOAD` segments of the ELF file whose first bytes are `headers`, which must
/// hold the ELF header and the whole program header table; no other byte of `headers` is read.
/// Every `PT_LOAD` without `PF_W` is listed, in ascending `p_offset` (the order of the table where
/// two are equal).
///
/// # Errors
/// [`ImageError::NotElf`], [`ImageError::Unsupported`], [`ImageError::Truncated`] if the table
/// does not fit in `headers` or a segment's file range overflows, [`ImageError::TooManySegments`],
/// [`ImageError::UnreadableSegment`], and [`ImageError::WritableHeaderSegment`].
pub fn read_only_segments(headers: &[u8]) -> Result<Segments, ImageError> {
    let Table { layout, big_endian, phentsize, range } = table_of(headers)?;
    let table = headers.get(range).ok_or(ImageError::Truncated)?;

    let mut segments =
        Segments { list: [Segment::default(); MAX_SEGMENTS], len: 0, header_vaddr: None };
    for phdr in table.chunks_exact(phentsize) {
        let read = |at: usize, width: usize| {
            field(phdr, at, width, big_endian).ok_or(ImageError::Truncated)
        };
        if read(0, 4)? != PT_LOAD {
            continue;
        }
        let segment = Segment {
            offset: read(layout.p_offset, layout.p_word)?,
            vaddr: read(layout.p_vaddr, layout.p_word)?,
            filesz: read(layout.p_filesz, layout.p_word)?,
        };
        let flags = read(layout.p_flags, 4)?;
        if segment.offset == 0 && segments.header_vaddr.is_none() {
            if flags & PF_W != 0 {
                return Err(ImageError::WritableHeaderSegment);
            }
            segments.header_vaddr = Some(segment.vaddr);
        }
        if flags & PF_W != 0 {
            continue;
        }
        if flags & PF_R == 0 {
            return Err(ImageError::UnreadableSegment);
        }
        if segment.offset.checked_add(segment.filesz).is_none() {
            return Err(ImageError::Truncated);
        }
        segments.insert(segment)?;
    }
    Ok(segments)
}

/// The file offset of the slot: the one place [`SLOT_MAGIC`] occurs in `image`.
///
/// # Errors
/// [`ImageError::NoSlot`] or [`ImageError::MultipleSlots`].
pub fn find_slot(image: &[u8]) -> Result<u64, ImageError> {
    match occurrences(image, SLOT_MAGIC_FIRST, SLOT_MAGIC_TAG) {
        (Some(at), false) => Ok(at),
        (None, _) => Err(ImageError::NoSlot),
        (Some(_), true) => Err(ImageError::MultipleSlots),
    }
}

/// The file offset of the test marker: the one place [`TEST_MARKER`] occurs in `image`. `Ok`
/// means the program was built with the software integrity test (`bouncycastle-digest` with its
/// `fips` feature, and `--cfg bouncycastle_fips_integrity`), which a slot alone does not show.
/// A post-link tool calls this before it writes a value into the slot.
///
/// # Errors
/// [`ImageError::NoTestMarker`] or [`ImageError::MultipleTestMarkers`].
pub fn find_test_marker(image: &[u8]) -> Result<u64, ImageError> {
    match occurrences(image, TEST_MARKER_FIRST, TEST_MARKER_TAG) {
        (Some(at), false) => Ok(at),
        (None, _) => Err(ImageError::NoTestMarker),
        (Some(_), true) => Err(ImageError::MultipleTestMarkers),
    }
}

/// Where the 16 bytes that start with `first` and have the [`magic_tag`] `tag` first occur in
/// `image`, and whether they occur again.
fn occurrences(image: &[u8], first: u8, tag: u64) -> (Option<u64>, bool) {
    let mut found = image
        .windows(SLOT_MAGIC_LEN)
        .enumerate()
        .filter(|(_, w)| w[0] == first && magic_tag(w) == tag);
    (found.next().map(|(at, _)| at as u64), found.next().is_some())
}

/// A 64-bit tag of `bytes`: each byte added in, then a multiplication by an arbitrary odd constant
/// and a fold of the high half into the low. Not a cryptographic hash, and it need not be:
/// [`find_slot`] and [`find_test_marker`] use it only to tell [`SLOT_MAGIC`] and [`TEST_MARKER`]
/// from other bytes of a file, where a chance match of 64 bits is not a practical concern.
///
/// It exists so that the code that searches for the magic does not contain the magic. A plain
/// comparison with [`SLOT_MAGIC`] compiles to a 16-byte constant in the read-only data of every
/// program that calls [`find_slot`]. The post-link tool is such a program: run on itself, it
/// would find that constant, take it for a slot, and write 64 bytes over whatever follows it.
/// With the tag, the only place the magic's bytes occur in a program is its slot, and the only
/// place the marker's is beside its integrity test.
const fn magic_tag(bytes: &[u8]) -> u64 {
    let mut tag = 0u64;
    let mut i = 0;
    while i < bytes.len() {
        tag = (tag ^ bytes[i] as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        tag ^= tag >> 32;
        i += 1;
    }
    tag
}

/// The first byte of [`SLOT_MAGIC`], which [`find_slot`] looks for before it computes a tag. A
/// constant of its own for the reason [`SLOT_MAGIC_LEN`] is.
const SLOT_MAGIC_FIRST: u8 = SLOT_MAGIC[0];

/// [`magic_tag`] of [`SLOT_MAGIC`], evaluated at compile time.
const SLOT_MAGIC_TAG: u64 = magic_tag(&SLOT_MAGIC);

/// The first byte of [`TEST_MARKER`] and its [`magic_tag`], as for [`SLOT_MAGIC`].
const TEST_MARKER_FIRST: u8 = TEST_MARKER[0];
const TEST_MARKER_TAG: u64 = magic_tag(&TEST_MARKER);

// `occurrences` reads windows of one length for both.
const _: () = assert!(TEST_MARKER.len() == SLOT_MAGIC_LEN);

/// `segment`'s bytes in the file `image`, if they are all inside it.
pub fn file_bytes<'a>(image: &'a [u8], segment: &Segment) -> Option<&'a [u8]> {
    let start = usize::try_from(segment.offset).ok()?;
    let len = usize::try_from(segment.filesz).ok()?;
    image.get(start..start.checked_add(len)?)
}

/// Feeds `update` the bytes the integrity value covers, of the ELF file `image` with its slot at
/// file offset `slot_offset`: the bytes up to the end of the slot's magic, then the bytes after
/// the slot. An HMAC over
/// what `update` is given, in that order, is the value. It is a [`FileWalk`] over the whole file
/// at once.
///
/// # Errors
/// Those of [`read_only_segments`]; [`ImageError::SlotOutsideSegments`] if no read-only segment
/// holds the whole slot, before anything is fed; [`ImageError::Truncated`] if a read-only
/// segment's bytes reach past the end of `image`, in which case what was fed is to be discarded.
pub fn for_each_hashed_range(
    image: &[u8],
    slot_offset: u64,
    update: impl FnMut(&[u8]),
) -> Result<(), ImageError> {
    let segments = read_only_segments(image)?;
    let mut walk = FileWalk::new(&segments, slot_offset)?;
    walk.feed(image, |s| file_bytes(image, s), update)?;
    walk.finish()
}

/// One pass over a program's file, from its first byte to its last, in pieces of any length: it
/// hands on the bytes the integrity value covers, and compares each read-only segment's bytes in
/// the file with the same segment as the caller has it, which for the running program is where
/// the loader mapped it.
///
/// The value is right, and the comparison complete, only if every [`Self::feed`] and then
/// [`Self::finish`] returned `Ok`.
#[derive(Debug)]
pub struct FileWalk<'s> {
    segments: &'s Segments,
    /// The file offsets of the first byte of the slot's value and of the byte after its last.
    value: (u64, u64),
    /// How many bytes of the file have been fed.
    fed: u64,
}

impl<'s> FileWalk<'s> {
    /// A walk at the start of the file whose read-only segments are `segments`, with its slot at
    /// file offset `slot_offset`.
    ///
    /// # Errors
    /// [`ImageError::SlotOutsideSegments`] if no segment holds the whole slot.
    pub fn new(segments: &'s Segments, slot_offset: u64) -> Result<Self, ImageError> {
        let slot_end =
            slot_offset.checked_add(SLOT_LEN as u64).ok_or(ImageError::SlotOutsideSegments)?;
        // `read_only_segments` checked that `offset + filesz` does not overflow.
        if !segments
            .as_slice()
            .iter()
            .any(|s| s.offset <= slot_offset && slot_end <= s.offset + s.filesz)
        {
            return Err(ImageError::SlotOutsideSegments);
        }
        // No overflow: the magic is inside the slot, which ends at `slot_end`.
        Ok(Self { segments, value: (slot_offset + SLOT_MAGIC_LEN as u64, slot_end), fed: 0 })
    }

    /// Takes the next `piece.len()` bytes of the file. Each part of a read-only segment that
    /// lies in `piece` is compared with the same part of `mapped(segment)`, the segment's
    /// `p_filesz` bytes in memory; then `update` is given the bytes of `piece` that are outside
    /// the slot's value, in file order, and never an empty slice.
    ///
    /// # Errors
    /// Nothing is given to `update` if a comparison fails: [`ImageError::MappedSegmentDiffers`];
    /// [`ImageError::Truncated`] if `mapped` has no bytes, or a different number than `filesz`,
    /// for a segment in `piece`, or the file would be longer than a `u64` counts.
    pub fn feed<'m>(
        &mut self,
        piece: &[u8],
        mut mapped: impl FnMut(&Segment) -> Option<&'m [u8]>,
        mut update: impl FnMut(&[u8]),
    ) -> Result<(), ImageError> {
        let start = self.fed;
        let end = start.checked_add(piece.len() as u64).ok_or(ImageError::Truncated)?;
        // An offset of the file within `start..=end`, as an index into `piece`.
        let index = |offset: u64| (offset - start) as usize;

        for segment in self.segments.as_slice() {
            let from = segment.offset.max(start);
            let to = (segment.offset + segment.filesz).min(end);
            if from >= to {
                continue;
            }
            let in_memory = mapped(segment).ok_or(ImageError::Truncated)?;
            if in_memory.len() as u64 != segment.filesz {
                return Err(ImageError::Truncated);
            }
            // Both bounds are within the segment, whose length is `in_memory.len()`.
            let same_part =
                &in_memory[(from - segment.offset) as usize..(to - segment.offset) as usize];
            if piece[index(from)..index(to)] != *same_part {
                return Err(ImageError::MappedSegmentDiffers);
            }
        }

        let before = &piece[..index(self.value.0.clamp(start, end))];
        let after = &piece[index(self.value.1.clamp(start, end))..];
        for part in [before, after] {
            if !part.is_empty() {
                update(part);
            }
        }
        self.fed = end;
        Ok(())
    }

    /// Ends the walk at the end of the file.
    ///
    /// # Errors
    /// [`ImageError::Truncated`] if the file ended before the last byte of a read-only segment,
    /// and so before the end of the slot.
    pub fn finish(self) -> Result<(), ImageError> {
        if self.segments.as_slice().iter().any(|s| s.offset + s.filesz > self.fed) {
            return Err(ImageError::Truncated);
        }
        Ok(())
    }
}
